// Copyright (C) 2025-2026, Hanzo Industries, Inc. All rights reserved.
// SPDX-License-Identifier: MIT OR Apache-2.0

package pqtx

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"
)

// Golden vectors generated directly by hanzod/v0.2.6 (lux-evm v0.1.13 src/pq_tx.rs)
// using FIPS 204 ML-DSA-65 seed = [0x11; 32], context = "lux-evm-pq-tx-v1".
const (
	goldenSenderLower = "0x879d9cb8a08b5ca7fe643de117d9055ddb55df35"
	goldenPKPrefixHex = "b1f7a2c606aef9f29e79e78147e9b522"

	// Vector 1: lux-evm sample_tx(36963, 7)
	v1SigningHash = "0x715ce1d8166a9a28d5384b78fbbc44b454eb05c3a6681e2a0bfe11a17ea2784c"
	v1TxHash      = "0xf2d5060309fcd21b494918eda22def3dff3009fad86d451997c315bb1d479344"
	v1RawLen      = 5321
	v1SigPrefix   = "65104556f363e246f56e8fea6195e653b3e4a577a2eebb6261ffcab043466536"
	v1RawPrefix   = "50f914c582906307843b9aca008506fc23ac00830186a09400000000000000000000000000000000000000ff8204d284deadbeefc001b907a0b1f7a2c606aef9"

	// Vector 2: EIP-2470 CREATE2 call shape to 0x914d7Fec6aaC8cd542e72Bca78B30650d45643d7
	v2SigningHash = "0xf1665b797539f25909faae5c9bb6ef879c44816b6156812eddd492f0cbf349bc"
	v2TxHash      = "0x8e63db9821aaee63f00eeb1b41d5189348b4549ae05d972fb9ed1a5be88c319c"
	v2RawLen      = 5351

	// Vector 3: Contract creation (to = nil)
	v3SigningHash = "0xc72a886a5dda422a5312f9d9409f9217af0f02d7d2be0741f93d9a753ac6af36"
	v3TxHash      = "0xdc9e545a0b6fca5a077cd0cb447a5de01b4353ae2e26e2bc0bf6c0b3447f6fe6"
	v3RawLen      = 5296
)

func repeatedSeed(b byte) [32]byte {
	var s [32]byte
	for i := range s {
		s[i] = b
	}
	return s
}

func mustAddr(t *testing.T, s string) Address {
	t.Helper()
	a, err := ParseAddress(s)
	if err != nil {
		t.Fatalf("ParseAddress(%q): %v", s, err)
	}
	return a
}

// TestGoldenParityWithLuxEVM_HanzodV026 verifies byte-for-byte parity between
// this Go 0x50 ML-DSA-65 encoder/signer and hanzod/v0.2.6 (lux-evm src/pq_tx.rs).
func TestGoldenParityWithLuxEVM_HanzodV026(t *testing.T) {
	seed := repeatedSeed(0x11)

	// Vector 1: Exact sample_tx(36963, 7) from lux-evm/src/pq_tx.rs
	to1 := mustAddr(t, "0x00000000000000000000000000000000000000ff")
	signed1, err := (TxPq{
		ChainID:              36963,
		Nonce:                7,
		MaxPriorityFeePerGas: big.NewInt(1_000_000_000),
		MaxFeePerGas:         big.NewInt(30_000_000_000),
		GasLimit:             100_000,
		To:                   &to1,
		Value:                big.NewInt(1_234),
		Data:                 []byte{0xde, 0xad, 0xbe, 0xef},
		SigScheme:            SchemeMLDSA65,
	}).SignMLDSA65Seed(seed)
	if err != nil {
		t.Fatalf("SignMLDSA65Seed(v1): %v", err)
	}

	if got := hex.EncodeToString(signed1.Tx.PublicKey[:16]); got != goldenPKPrefixHex {
		t.Fatalf("pk prefix mismatch: got %s want %s", got, goldenPKPrefixHex)
	}
	sender1, err := signed1.VerifyAndRecover()
	if err != nil {
		t.Fatalf("VerifyAndRecover(v1): %v", err)
	}
	if sender1.Hex() != goldenSenderLower {
		t.Fatalf("HIP-0085 sender mismatch: got %s want %s", sender1.Hex(), goldenSenderLower)
	}
	sigHash1, err := signed1.Tx.SigningHash()
	if err != nil {
		t.Fatalf("SigningHash(v1): %v", err)
	}
	if sigHash1.Hex() != v1SigningHash {
		t.Fatalf("v1 signing_hash mismatch: got %s want %s", sigHash1.Hex(), v1SigningHash)
	}
	if got := hex.EncodeToString(signed1.Signature[:32]); got != v1SigPrefix {
		t.Fatalf("v1 ML-DSA-65 deterministic sig prefix mismatch: got %s want %s", got, v1SigPrefix)
	}
	raw1, err := signed1.Encoded2718()
	if err != nil {
		t.Fatalf("Encoded2718(v1): %v", err)
	}
	if len(raw1) != v1RawLen {
		t.Fatalf("v1 raw length mismatch: got %d want %d", len(raw1), v1RawLen)
	}
	if got := hex.EncodeToString(raw1[:64]); got != v1RawPrefix {
		t.Fatalf("v1 raw prefix mismatch:\n got  %s\n want %s", got, v1RawPrefix)
	}
	if signed1.TxHash().Hex() != v1TxHash {
		t.Fatalf("v1 tx_hash mismatch: got %s want %s", signed1.TxHash().Hex(), v1TxHash)
	}

	// Decode round-trip
	dec1, err := Decode2718(raw1)
	if err != nil {
		t.Fatalf("Decode2718(v1): %v", err)
	}
	if dec1.TxHash() != signed1.TxHash() {
		t.Fatalf("decoded tx_hash mismatch: got %s want %s", dec1.TxHash().Hex(), signed1.TxHash().Hex())
	}
	rec1, err := dec1.VerifyAndRecover()
	if err != nil || rec1 != sender1 {
		t.Fatalf("decoded verify failed: sender=%s err=%v", rec1.Hex(), err)
	}

	// Vector 2: EIP-2470 CREATE2 call shape on Hanzo 36963
	to2 := mustAddr(t, "0x914d7Fec6aaC8cd542e72Bca78B30650d45643d7")
	data2 := bytes.Repeat([]byte{0xaa}, 36)
	signed2, err := (TxPq{
		ChainID:              36963,
		Nonce:                0,
		MaxPriorityFeePerGas: big.NewInt(1_000_000_000),
		MaxFeePerGas:         big.NewInt(30_000_000_000),
		GasLimit:             3_000_000,
		To:                   &to2,
		Value:                big.NewInt(0),
		Data:                 data2,
		SigScheme:            SchemeMLDSA65,
	}).SignMLDSA65Seed(seed)
	if err != nil {
		t.Fatalf("SignMLDSA65Seed(v2): %v", err)
	}
	sigHash2, _ := signed2.Tx.SigningHash()
	raw2, _ := signed2.Encoded2718()
	if sigHash2.Hex() != v2SigningHash {
		t.Fatalf("v2 signing_hash mismatch: got %s want %s", sigHash2.Hex(), v2SigningHash)
	}
	if signed2.TxHash().Hex() != v2TxHash {
		t.Fatalf("v2 tx_hash mismatch: got %s want %s", signed2.TxHash().Hex(), v2TxHash)
	}
	if len(raw2) != v2RawLen {
		t.Fatalf("v2 raw len mismatch: got %d want %d", len(raw2), v2RawLen)
	}

	// Vector 3: Contract creation (to == nil)
	signed3, err := (TxPq{
		ChainID:              36963,
		Nonce:                1,
		MaxPriorityFeePerGas: big.NewInt(0),
		MaxFeePerGas:         big.NewInt(25_000_000_000),
		GasLimit:             500_000,
		To:                   nil,
		Value:                big.NewInt(0),
		Data:                 []byte{0x60, 0x00, 0x60, 0x00, 0xf3},
		SigScheme:            SchemeMLDSA65,
	}).SignMLDSA65Seed(seed)
	if err != nil {
		t.Fatalf("SignMLDSA65Seed(v3): %v", err)
	}
	sigHash3, _ := signed3.Tx.SigningHash()
	raw3, _ := signed3.Encoded2718()
	if sigHash3.Hex() != v3SigningHash {
		t.Fatalf("v3 signing_hash mismatch: got %s want %s", sigHash3.Hex(), v3SigningHash)
	}
	if signed3.TxHash().Hex() != v3TxHash {
		t.Fatalf("v3 tx_hash mismatch: got %s want %s", signed3.TxHash().Hex(), v3TxHash)
	}
	if len(raw3) != v3RawLen {
		t.Fatalf("v3 raw len mismatch: got %d want %d", len(raw3), v3RawLen)
	}
	dec3, err := Decode2718(raw3)
	if err != nil {
		t.Fatalf("Decode2718(v3): %v", err)
	}
	if dec3.Tx.To != nil {
		t.Fatalf("v3 decoded To should be nil for CREATE, got %s", dec3.Tx.To.Hex())
	}
}

func TestTamperedSignatureOrFieldsRejected(t *testing.T) {
	seed := repeatedSeed(0x33)
	to := mustAddr(t, "0x914d7Fec6aaC8cd542e72Bca78B30650d45643d7")
	signed, err := (TxPq{
		ChainID:              36963,
		Nonce:                0,
		MaxPriorityFeePerGas: big.NewInt(1_000_000_000),
		MaxFeePerGas:         big.NewInt(30_000_000_000),
		GasLimit:             1_000_000,
		To:                   &to,
		Value:                big.NewInt(0),
		Data:                 []byte{0x01, 0x02, 0x03},
		SigScheme:            SchemeMLDSA65,
	}).SignMLDSA65Seed(seed)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	// Flip 1 bit in signature
	badSig := append([]byte(nil), signed.Signature...)
	badSig[42] ^= 0x01
	t1, _ := NewSignedTxPq(signed.Tx, badSig)
	if _, err := t1.VerifyAndRecover(); err == nil {
		t.Fatal("expected tampered signature to fail verification")
	}

	// Mutate chainId
	txWrongChain := signed.Tx
	txWrongChain.ChainID = 99999
	t2, _ := NewSignedTxPq(txWrongChain, signed.Signature)
	if _, err := t2.VerifyAndRecover(); err == nil {
		t.Fatal("expected mutated chainId to fail verification")
	}

	// Mutate value
	txWrongValue := signed.Tx
	txWrongValue.Value = big.NewInt(1)
	t3, _ := NewSignedTxPq(txWrongValue, signed.Signature)
	if _, err := t3.VerifyAndRecover(); err == nil {
		t.Fatal("expected mutated value to fail verification")
	}
}

func TestAccessListRoundTripAndSchemeDomainSeparation(t *testing.T) {
	seed := repeatedSeed(0x44)
	to := mustAddr(t, "0x14F2982D601c9458F93bd70B218933A6f8165e7b")
	slot := Keccak256([]byte("hanzo.dao.safe.v1"))
	signed, err := (TxPq{
		ChainID:              36963,
		Nonce:                2,
		MaxPriorityFeePerGas: big.NewInt(1_000_000_000),
		MaxFeePerGas:         big.NewInt(30_000_000_000),
		GasLimit:             500_000,
		To:                   &to,
		Value:                big.NewInt(0),
		Data:                 []byte{0x16, 0x88, 0xf0, 0xb9},
		AccessList: []AccessTuple{
			{Address: to, StorageKeys: []Hash{slot}},
		},
		SigScheme: SchemeMLDSA65,
	}).SignMLDSA65Seed(seed)
	if err != nil {
		t.Fatalf("sign with access list: %v", err)
	}
	raw, err := signed.Encoded2718()
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	dec, err := Decode2718(raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(dec.Tx.AccessList) != 1 || len(dec.Tx.AccessList[0].StorageKeys) != 1 || dec.Tx.AccessList[0].StorageKeys[0] != slot {
		t.Fatalf("access list round-trip mismatch: %+v", dec.Tx.AccessList)
	}
	if _, err := dec.VerifyAndRecover(); err != nil {
		t.Fatalf("verify access list tx: %v", err)
	}

	// Verify scheme domain separation matches lux-evm
	key := bytes.Repeat([]byte{0xab}, 32)
	a65, _ := DerivePQAddress(SchemeMLDSA65, key)
	a87, _ := DerivePQAddress(SchemeMLDSA87, key)
	aSlh, _ := DerivePQAddress(SchemeSLHDSASHA2128, key)
	if a65 == a87 || a65 == aSlh || a87 == aSlh {
		t.Fatalf("expected distinct addresses across PQ schemes: %s %s %s", a65.Hex(), a87.Hex(), aSlh.Hex())
	}

	// Verify EIP-55 checksum formatting on known Hanzo Safe address
	safeAddr := mustAddr(t, "0xf20a4a55c634f793cb69173768dd948b15a65915")
	if safeAddr.EIP55() != "0xf20a4A55C634F793CB69173768Dd948B15A65915" {
		t.Fatalf("EIP-55 mismatch: got %s", safeAddr.EIP55())
	}
	if !strings.EqualFold(safeAddr.Hex(), safeAddr.EIP55()) {
		t.Fatal("hex/EIP55 mismatch")
	}
}
