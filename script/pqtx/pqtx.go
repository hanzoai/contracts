// Copyright (C) 2025-2026, Hanzo Industries, Inc. All rights reserved.
// SPDX-License-Identifier: MIT OR Apache-2.0

// Package pqtx implements the canonical EIP-2718 0x50 Post-Quantum EVM
// transaction envelope matching hanzod/v0.2.6 (lux-evm/src/pq_tx.rs) byte-for-byte.
//
// Wire format:
//
//	envelope = 0x50 || rlp([
//	    chain_id,
//	    nonce,
//	    max_priority_fee_per_gas,
//	    max_fee_per_gas,
//	    gas_limit,
//	    to,          // empty bytes for CREATE, 20 bytes for CALL
//	    value,
//	    data,
//	    access_list,
//	    sig_scheme,  // 1 = ML-DSA-65, 2 = ML-DSA-87, 3 = SLH-DSA-SHA2-128s
//	    public_key,
//	    signature,
//	])
//
// Signing hash:
//
//	signing_hash = keccak256(0x50 || rlp([
//	    chain_id, nonce, max_priority_fee_per_gas, max_fee_per_gas,
//	    gas_limit, to, value, data, access_list, sig_scheme, public_key,
//	]))
//
// Signature (ML-DSA-65, FIPS 204 §5.3 deterministic):
//
//	sig = ML-DSA-65.Sign(sk, signing_hash, ctx="lux-evm-pq-tx-v1", randomized=false)
//
// Sender derivation (HIP-0085):
//
//	ML-DSA-65 (0x01): keccak256(public_key)[12:32]
//	ML-DSA-87 (0x02): keccak256(0x02 || public_key)[12:32]
//	SLH-DSA   (0x03): keccak256(0x03 || public_key)[12:32]
package pqtx

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"golang.org/x/crypto/sha3"
)

const (
	// TxType is the EIP-2718 transaction type byte for native PQ EVM transactions ('P').
	TxType byte = 0x50

	// Context is the FIPS 204 §5.3 / FIPS 205 §10.2 domain separation context string.
	Context = "lux-evm-pq-tx-v1"

	// HanzoMainnetChainID is the canonical Hanzo Mainnet chain ID.
	HanzoMainnetChainID uint64 = 36963
)

// SigScheme identifies the post-quantum signature algorithm in a 0x50 envelope.
type SigScheme uint8

const (
	SchemeMLDSA65       SigScheme = 1 // FIPS 204 ML-DSA-65: 1952-byte pk, 3309-byte sig
	SchemeMLDSA87       SigScheme = 2 // FIPS 204 ML-DSA-87: 2592-byte pk, 4627-byte sig
	SchemeSLHDSASHA2128 SigScheme = 3 // FIPS 205 SLH-DSA-SHA2-128s: 32-byte pk, 7856-byte sig
)

// PublicKeyLen returns the exact encoded public key length for the scheme.
func (s SigScheme) PublicKeyLen() int {
	switch s {
	case SchemeMLDSA65:
		return 1952
	case SchemeMLDSA87:
		return 2592
	case SchemeSLHDSASHA2128:
		return 32
	default:
		return 0
	}
}

// SignatureLen returns the exact encoded signature length for the scheme.
func (s SigScheme) SignatureLen() int {
	switch s {
	case SchemeMLDSA65:
		return 3309
	case SchemeMLDSA87:
		return 4627
	case SchemeSLHDSASHA2128:
		return 7856
	default:
		return 0
	}
}

// Address is a 20-byte EVM address.
type Address [20]byte

// Hex returns the lowercase 0x-prefixed hex representation.
func (a Address) Hex() string {
	return "0x" + hex.EncodeToString(a[:])
}

// EIP55 returns the EIP-55 checksummed hex address.
func (a Address) EIP55() string {
	lower := hex.EncodeToString(a[:])
	hash := Keccak256([]byte(lower))
	out := make([]byte, 42)
	out[0], out[1] = '0', 'x'
	for i := 0; i < 40; i++ {
		c := lower[i]
		if c >= 'a' && c <= 'f' {
			nib := hash[i/2]
			if i%2 == 0 {
				nib >>= 4
			} else {
				nib &= 0x0f
			}
			if nib >= 8 {
				c -= 32
			}
		}
		out[2+i] = c
	}
	return string(out)
}

// ParseAddress parses a 20-byte hex address (with or without 0x prefix).
func ParseAddress(s string) (Address, error) {
	var a Address
	s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
	if len(s) != 40 {
		return a, fmt.Errorf("invalid address length %d (want 40 hex chars)", len(s))
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return a, fmt.Errorf("invalid address hex: %w", err)
	}
	copy(a[:], b)
	return a, nil
}

// Hash is a 32-byte Keccak-256 digest.
type Hash [32]byte

// Hex returns the lowercase 0x-prefixed hex representation.
func (h Hash) Hex() string {
	return "0x" + hex.EncodeToString(h[:])
}

// AccessTuple represents a single EIP-2930 access list entry.
type AccessTuple struct {
	Address     Address
	StorageKeys []Hash
}

// TxPq is an unsigned EIP-2718 0x50 post-quantum EVM transaction payload.
type TxPq struct {
	ChainID              uint64
	Nonce                uint64
	MaxPriorityFeePerGas *big.Int
	MaxFeePerGas         *big.Int
	GasLimit             uint64
	To                   *Address // nil for contract creation
	Value                *big.Int
	Data                 []byte
	AccessList           []AccessTuple
	SigScheme            SigScheme
	PublicKey            []byte
}

// SignedTxPq is a signed EIP-2718 0x50 transaction with cached wire hash.
type SignedTxPq struct {
	Tx        TxPq
	Signature []byte
	txHash    Hash
}

// Keccak256 computes the Ethereum legacy Keccak-256 digest.
func Keccak256(parts ...[]byte) Hash {
	h := sha3.NewLegacyKeccak256()
	for _, p := range parts {
		_, _ = h.Write(p)
	}
	var out Hash
	h.Sum(out[:0])
	return out
}

// DerivePQAddress derives the deterministic 20-byte EVM sender address matching
// lux-evm::pq_tx::derive_pq_address (HIP-0085 exact for ML-DSA-65).
func DerivePQAddress(scheme SigScheme, publicKey []byte) (Address, error) {
	var addr Address
	var digest Hash
	switch scheme {
	case SchemeMLDSA65:
		digest = Keccak256(publicKey)
	case SchemeMLDSA87, SchemeSLHDSASHA2128:
		digest = Keccak256([]byte{byte(scheme)}, publicKey)
	default:
		return addr, fmt.Errorf("unknown PQ signature scheme: %d", scheme)
	}
	copy(addr[:], digest[12:32])
	return addr, nil
}

// SenderAddress returns the deterministic 20-byte sender address for this tx.
func (tx *TxPq) SenderAddress() (Address, error) {
	return DerivePQAddress(tx.SigScheme, tx.PublicKey)
}

// SigningHash computes keccak256(0x50 || rlp([11 unsigned fields])).
func (tx *TxPq) SigningHash() (Hash, error) {
	payload, err := tx.encodeUnsignedFields()
	if err != nil {
		return Hash{}, err
	}
	list := rlpWrapList(payload)
	return Keccak256([]byte{TxType}, list), nil
}

// SignMLDSA65Seed deterministically signs the transaction using a 32-byte FIPS 204
// ML-DSA-65 seed under context "lux-evm-pq-tx-v1" (matching lux-evm sign_mldsa65).
func (tx TxPq) SignMLDSA65Seed(seed [mldsa65.SeedSize]byte) (*SignedTxPq, error) {
	pk, sk := mldsa65.NewKeyFromSeed(&seed)
	return tx.SignMLDSA65(pk, sk)
}

// SignMLDSA65 deterministically signs the transaction with an ML-DSA-65 keypair.
func (tx TxPq) SignMLDSA65(pk *mldsa65.PublicKey, sk *mldsa65.PrivateKey) (*SignedTxPq, error) {
	pkBytes, err := pk.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("marshal ML-DSA-65 public key: %w", err)
	}
	tx.SigScheme = SchemeMLDSA65
	tx.PublicKey = pkBytes

	sigHash, err := tx.SigningHash()
	if err != nil {
		return nil, err
	}
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(sk, sigHash[:], []byte(Context), false, sig); err != nil {
		return nil, fmt.Errorf("ML-DSA-65 sign: %w", err)
	}
	return NewSignedTxPq(tx, sig)
}

// SignMLDSA87Seed deterministically signs the transaction using a 32-byte FIPS 204
// ML-DSA-87 seed under context "lux-evm-pq-tx-v1" (matching lux-evm sign_mldsa87).
func (tx TxPq) SignMLDSA87Seed(seed [mldsa87.SeedSize]byte) (*SignedTxPq, error) {
	pk, sk := mldsa87.NewKeyFromSeed(&seed)
	pkBytes, err := pk.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("marshal ML-DSA-87 public key: %w", err)
	}
	tx.SigScheme = SchemeMLDSA87
	tx.PublicKey = pkBytes

	sigHash, err := tx.SigningHash()
	if err != nil {
		return nil, err
	}
	sig := make([]byte, mldsa87.SignatureSize)
	if err := mldsa87.SignTo(sk, sigHash[:], []byte(Context), false, sig); err != nil {
		return nil, fmt.Errorf("ML-DSA-87 sign: %w", err)
	}
	return NewSignedTxPq(tx, sig)
}

// NewSignedTxPq constructs a SignedTxPq and computes its EIP-2718 transaction hash.
func NewSignedTxPq(tx TxPq, sig []byte) (*SignedTxPq, error) {
	s := &SignedTxPq{
		Tx:        tx,
		Signature: append([]byte(nil), sig...),
	}
	raw, err := s.Encoded2718()
	if err != nil {
		return nil, err
	}
	s.txHash = Keccak256(raw)
	return s, nil
}

// TxHash returns keccak256(0x50 || rlp([12 fields])).
func (s *SignedTxPq) TxHash() Hash {
	return s.txHash
}

// Encoded2718 returns the EIP-2718 wire bytes: 0x50 || rlp([12 fields]).
func (s *SignedTxPq) Encoded2718() ([]byte, error) {
	unsigned, err := s.Tx.encodeUnsignedFields()
	if err != nil {
		return nil, err
	}
	payload := make([]byte, 0, len(unsigned)+len(s.Signature)+8)
	payload = append(payload, unsigned...)
	payload = append(payload, rlpEncodeBytes(s.Signature)...)

	list := rlpWrapList(payload)
	out := make([]byte, 1+len(list))
	out[0] = TxType
	copy(out[1:], list)
	return out, nil
}

// VerifyAndRecover verifies the PQ signature under context "lux-evm-pq-tx-v1"
// and returns the deterministic sender address.
func (s *SignedTxPq) VerifyAndRecover() (Address, error) {
	scheme := s.Tx.SigScheme
	expectedPK := scheme.PublicKeyLen()
	if expectedPK == 0 {
		return Address{}, fmt.Errorf("unknown PQ signature scheme: %d", scheme)
	}
	if len(s.Tx.PublicKey) != expectedPK {
		return Address{}, fmt.Errorf("invalid public key length for scheme %d: want %d, got %d",
			scheme, expectedPK, len(s.Tx.PublicKey))
	}
	expectedSig := scheme.SignatureLen()
	if len(s.Signature) != expectedSig {
		return Address{}, fmt.Errorf("invalid signature length for scheme %d: want %d, got %d",
			scheme, expectedSig, len(s.Signature))
	}

	sigHash, err := s.Tx.SigningHash()
	if err != nil {
		return Address{}, err
	}

	switch scheme {
	case SchemeMLDSA65:
		var pk mldsa65.PublicKey
		if err := pk.UnmarshalBinary(s.Tx.PublicKey); err != nil {
			return Address{}, fmt.Errorf("decode ML-DSA-65 public key: %w", err)
		}
		if !mldsa65.Verify(&pk, sigHash[:], []byte(Context), s.Signature) {
			return Address{}, errors.New("PQ signature verification failed")
		}
	case SchemeMLDSA87:
		var pk mldsa87.PublicKey
		if err := pk.UnmarshalBinary(s.Tx.PublicKey); err != nil {
			return Address{}, fmt.Errorf("decode ML-DSA-87 public key: %w", err)
		}
		if !mldsa87.Verify(&pk, sigHash[:], []byte(Context), s.Signature) {
			return Address{}, errors.New("PQ signature verification failed")
		}
	default:
		return Address{}, fmt.Errorf("verification for scheme %d not implemented in Go helper", scheme)
	}

	return DerivePQAddress(scheme, s.Tx.PublicKey)
}

// Decode2718 decodes an EIP-2718 0x50 raw transaction byte slice.
func Decode2718(raw []byte) (*SignedTxPq, error) {
	if len(raw) == 0 {
		return nil, errors.New("empty transaction")
	}
	if raw[0] != TxType {
		return nil, fmt.Errorf("unexpected tx type byte 0x%02x (want 0x%02x)", raw[0], TxType)
	}
	rest := raw[1:]
	isList, payload, tail, err := rlpReadHeader(rest)
	if err != nil {
		return nil, fmt.Errorf("decode outer RLP header: %w", err)
	}
	if !isList {
		return nil, errors.New("PQ tx payload is not an RLP list")
	}
	if len(tail) != 0 {
		return nil, errors.New("trailing bytes after PQ transaction")
	}

	r := payload
	readUint64 := func(name string) (uint64, error) {
		b, next, err := rlpReadBytes(r)
		if err != nil {
			return 0, fmt.Errorf("%s: %w", name, err)
		}
		r = next
		return bytesToUint64(b)
	}
	readBigInt := func(name string) (*big.Int, error) {
		b, next, err := rlpReadBytes(r)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		r = next
		if err := validateCanonicalUintBytes(b); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		return new(big.Int).SetBytes(b), nil
	}

	chainID, err := readUint64("chain_id")
	if err != nil {
		return nil, err
	}
	nonce, err := readUint64("nonce")
	if err != nil {
		return nil, err
	}
	maxPriorityFee, err := readBigInt("max_priority_fee_per_gas")
	if err != nil {
		return nil, err
	}
	maxFee, err := readBigInt("max_fee_per_gas")
	if err != nil {
		return nil, err
	}
	gasLimit, err := readUint64("gas_limit")
	if err != nil {
		return nil, err
	}

	toBytes, next, err := rlpReadBytes(r)
	if err != nil {
		return nil, fmt.Errorf("to: %w", err)
	}
	r = next
	var toPtr *Address
	switch len(toBytes) {
	case 0:
		toPtr = nil
	case 20:
		var a Address
		copy(a[:], toBytes)
		toPtr = &a
	default:
		return nil, fmt.Errorf("invalid 'to' length %d (want 0 or 20)", len(toBytes))
	}

	value, err := readBigInt("value")
	if err != nil {
		return nil, err
	}

	data, next, err := rlpReadBytes(r)
	if err != nil {
		return nil, fmt.Errorf("data: %w", err)
	}
	r = next

	alIsList, alPayload, next, err := rlpReadHeader(r)
	if err != nil {
		return nil, fmt.Errorf("access_list: %w", err)
	}
	if !alIsList {
		return nil, errors.New("access_list is not an RLP list")
	}
	r = next
	accessList, err := decodeAccessList(alPayload)
	if err != nil {
		return nil, err
	}

	schemeU64, err := readUint64("sig_scheme")
	if err != nil {
		return nil, err
	}
	if schemeU64 > 255 {
		return nil, fmt.Errorf("unknown PQ signature scheme: %d", schemeU64)
	}
	scheme := SigScheme(schemeU64)
	if scheme.PublicKeyLen() == 0 {
		return nil, fmt.Errorf("unknown PQ signature scheme: %d", scheme)
	}

	pubKey, next, err := rlpReadBytes(r)
	if err != nil {
		return nil, fmt.Errorf("public_key: %w", err)
	}
	r = next

	sig, next, err := rlpReadBytes(r)
	if err != nil {
		return nil, fmt.Errorf("signature: %w", err)
	}
	r = next

	if len(r) != 0 {
		return nil, errors.New("trailing bytes inside PQ tx list")
	}

	tx := TxPq{
		ChainID:              chainID,
		Nonce:                nonce,
		MaxPriorityFeePerGas: maxPriorityFee,
		MaxFeePerGas:         maxFee,
		GasLimit:             gasLimit,
		To:                   toPtr,
		Value:                value,
		Data:                 data,
		AccessList:           accessList,
		SigScheme:            scheme,
		PublicKey:            pubKey,
	}
	return NewSignedTxPq(tx, sig)
}

func (tx *TxPq) encodeUnsignedFields() ([]byte, error) {
	var buf bytes.Buffer
	buf.Write(rlpEncodeUint64(tx.ChainID))
	buf.Write(rlpEncodeUint64(tx.Nonce))

	mpf, err := rlpEncodeBigInt(tx.MaxPriorityFeePerGas)
	if err != nil {
		return nil, fmt.Errorf("max_priority_fee_per_gas: %w", err)
	}
	buf.Write(mpf)

	mf, err := rlpEncodeBigInt(tx.MaxFeePerGas)
	if err != nil {
		return nil, fmt.Errorf("max_fee_per_gas: %w", err)
	}
	buf.Write(mf)

	buf.Write(rlpEncodeUint64(tx.GasLimit))

	if tx.To == nil {
		buf.Write(rlpEncodeBytes(nil))
	} else {
		buf.Write(rlpEncodeBytes(tx.To[:]))
	}

	val, err := rlpEncodeBigInt(tx.Value)
	if err != nil {
		return nil, fmt.Errorf("value: %w", err)
	}
	buf.Write(val)

	buf.Write(rlpEncodeBytes(tx.Data))
	buf.Write(encodeAccessList(tx.AccessList))
	buf.Write(rlpEncodeUint64(uint64(tx.SigScheme)))
	buf.Write(rlpEncodeBytes(tx.PublicKey))

	return buf.Bytes(), nil
}

// -----------------------------------------------------------------------------
// Minimal canonical RLP encoder / decoder (zero external RLP deps)
// -----------------------------------------------------------------------------

func rlpEncodeUint64(v uint64) []byte {
	if v == 0 {
		return []byte{0x80}
	}
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	i := 0
	for i < 8 && b[i] == 0 {
		i++
	}
	return rlpEncodeBytes(b[i:])
}

func rlpEncodeBigInt(v *big.Int) ([]byte, error) {
	if v == nil || v.Sign() == 0 {
		return []byte{0x80}, nil
	}
	if v.Sign() < 0 {
		return nil, errors.New("negative integer not allowed in RLP")
	}
	return rlpEncodeBytes(v.Bytes()), nil
}

func rlpEncodeBytes(b []byte) []byte {
	n := len(b)
	if n == 1 && b[0] < 0x80 {
		return []byte{b[0]}
	}
	if n <= 55 {
		out := make([]byte, 1+n)
		out[0] = 0x80 + byte(n)
		copy(out[1:], b)
		return out
	}
	lenBytes := uintToMinimalBE(uint64(n))
	out := make([]byte, 1+len(lenBytes)+n)
	out[0] = 0xb7 + byte(len(lenBytes))
	copy(out[1:], lenBytes)
	copy(out[1+len(lenBytes):], b)
	return out
}

func rlpWrapList(payload []byte) []byte {
	n := len(payload)
	if n <= 55 {
		out := make([]byte, 1+n)
		out[0] = 0xc0 + byte(n)
		copy(out[1:], payload)
		return out
	}
	lenBytes := uintToMinimalBE(uint64(n))
	out := make([]byte, 1+len(lenBytes)+n)
	out[0] = 0xf7 + byte(len(lenBytes))
	copy(out[1:], lenBytes)
	copy(out[1+len(lenBytes):], payload)
	return out
}

func encodeAccessList(list []AccessTuple) []byte {
	var body bytes.Buffer
	for _, tuple := range list {
		var keys bytes.Buffer
		for _, k := range tuple.StorageKeys {
			keys.Write(rlpEncodeBytes(k[:]))
		}
		var item bytes.Buffer
		item.Write(rlpEncodeBytes(tuple.Address[:]))
		item.Write(rlpWrapList(keys.Bytes()))
		body.Write(rlpWrapList(item.Bytes()))
	}
	return rlpWrapList(body.Bytes())
}

func decodeAccessList(payload []byte) ([]AccessTuple, error) {
	if len(payload) == 0 {
		return nil, nil
	}
	var out []AccessTuple
	r := payload
	for len(r) > 0 {
		isList, item, next, err := rlpReadHeader(r)
		if err != nil {
			return nil, fmt.Errorf("access_list entry: %w", err)
		}
		if !isList {
			return nil, errors.New("access_list entry is not a list")
		}
		r = next

		addrBytes, rest, err := rlpReadBytes(item)
		if err != nil || len(addrBytes) != 20 {
			return nil, errors.New("invalid access_list address")
		}
		var addr Address
		copy(addr[:], addrBytes)

		keysIsList, keysPayload, rest, err := rlpReadHeader(rest)
		if err != nil || !keysIsList || len(rest) != 0 {
			return nil, errors.New("invalid access_list storage keys")
		}
		var keys []Hash
		kr := keysPayload
		for len(kr) > 0 {
			kb, knext, err := rlpReadBytes(kr)
			if err != nil || len(kb) != 32 {
				return nil, errors.New("invalid access_list storage key")
			}
			var h Hash
			copy(h[:], kb)
			keys = append(keys, h)
			kr = knext
		}
		out = append(out, AccessTuple{Address: addr, StorageKeys: keys})
	}
	return out, nil
}

func uintToMinimalBE(v uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	i := 0
	for i < 8 && b[i] == 0 {
		i++
	}
	return b[i:]
}

func rlpReadHeader(in []byte) (isList bool, payload []byte, tail []byte, err error) {
	if len(in) == 0 {
		return false, nil, nil, errors.New("unexpected EOF")
	}
	b := in[0]
	switch {
	case b < 0x80:
		return false, in[:1], in[1:], nil
	case b <= 0xb7:
		l := int(b - 0x80)
		if len(in) < 1+l {
			return false, nil, nil, errors.New("truncated byte string")
		}
		if l == 1 && in[1] < 0x80 {
			return false, nil, nil, errors.New("non-canonical single-byte RLP string")
		}
		return false, in[1 : 1+l], in[1+l:], nil
	case b <= 0xbf:
		ll := int(b - 0xb7)
		if len(in) < 1+ll {
			return false, nil, nil, errors.New("truncated long string length")
		}
		l, err := parseCanonicalLen(in[1 : 1+ll])
		if err != nil {
			return false, nil, nil, err
		}
		if l < 56 || uint64(len(in)-1-ll) < l {
			return false, nil, nil, errors.New("invalid or truncated long string")
		}
		end := 1 + ll + int(l)
		return false, in[1+ll : end], in[end:], nil
	case b <= 0xf7:
		l := int(b - 0xc0)
		if len(in) < 1+l {
			return false, nil, nil, errors.New("truncated short list")
		}
		return true, in[1 : 1+l], in[1+l:], nil
	default:
		ll := int(b - 0xf7)
		if len(in) < 1+ll {
			return false, nil, nil, errors.New("truncated long list length")
		}
		l, err := parseCanonicalLen(in[1 : 1+ll])
		if err != nil {
			return false, nil, nil, err
		}
		if l < 56 || uint64(len(in)-1-ll) < l {
			return false, nil, nil, errors.New("invalid or truncated long list")
		}
		end := 1 + ll + int(l)
		return true, in[1+ll : end], in[end:], nil
	}
}

func rlpReadBytes(in []byte) (val []byte, tail []byte, err error) {
	isList, payload, next, err := rlpReadHeader(in)
	if err != nil {
		return nil, nil, err
	}
	if isList {
		return nil, nil, errors.New("expected byte string, got list")
	}
	out := make([]byte, len(payload))
	copy(out, payload)
	return out, next, nil
}

func parseCanonicalLen(b []byte) (uint64, error) {
	if len(b) == 0 || b[0] == 0 {
		return 0, errors.New("non-canonical RLP length prefix")
	}
	var v uint64
	for _, x := range b {
		v = (v << 8) | uint64(x)
	}
	return v, nil
}

func validateCanonicalUintBytes(b []byte) error {
	if len(b) > 0 && b[0] == 0 {
		return errors.New("non-canonical leading zero in integer")
	}
	return nil
}

func bytesToUint64(b []byte) (uint64, error) {
	if err := validateCanonicalUintBytes(b); err != nil {
		return 0, err
	}
	if len(b) > 8 {
		return 0, fmt.Errorf("uint64 overflow (%d bytes)", len(b))
	}
	var v uint64
	for _, x := range b {
		v = (v << 8) | uint64(x)
	}
	return v, nil
}
