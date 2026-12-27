// Copyright (C) 2025-2026, Hanzo Industries, Inc. All rights reserved.
// SPDX-License-Identifier: MIT OR Apache-2.0

// pqtx is a minimal CLI for deriving HIP-0085 ML-DSA-65 addresses and signing
// or verifying EIP-2718 0x50 Post-Quantum EVM transactions for Hanzo Mainnet
// (chainId 36963, pqOnlyTimestamp: 0).
//
// Security: NEVER prints private seeds or secret keys to stdout or stderr.
package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"os"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/hanzoai/contracts/script/pqtx"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "address":
		err = cmdAddress(os.Args[2:])
	case "sign":
		err = cmdSign(os.Args[2:])
	case "verify":
		err = cmdVerify(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: pqtx <address|sign|verify> [flags]
  address [--seed-file PATH | env PQ_SEED_HEX]
  sign    --chain-id 36963 --nonce N --to 0x... --gas-limit G --max-fee-per-gas W --max-priority-fee W [--value 0] [--data 0x... | --data-file PATH] [--seed-file PATH | env PQ_SEED_HEX]
  verify  --raw 0x50... [--raw-file PATH]`)
}

func loadSeed(seedFile string) ([mldsa65.SeedSize]byte, error) {
	var seed [mldsa65.SeedSize]byte
	var raw string
	if seedFile != "" {
		b, err := os.ReadFile(seedFile)
		if err != nil {
			return seed, fmt.Errorf("read seed file: %w", err)
		}
		raw = strings.TrimSpace(string(b))
	} else {
		raw = strings.TrimSpace(os.Getenv("PQ_SEED_HEX"))
	}
	if raw == "" {
		return seed, errors.New("missing ML-DSA-65 seed: set PQ_SEED_HEX env or --seed-file")
	}
	raw = strings.TrimPrefix(strings.TrimPrefix(raw, "0x"), "0X")
	b, err := hex.DecodeString(raw)
	if err != nil {
		return seed, errors.New("invalid ML-DSA-65 seed hex encoding")
	}
	if len(b) != mldsa65.SeedSize {
		return seed, fmt.Errorf("invalid ML-DSA-65 seed length %d bytes (want %d)", len(b), mldsa65.SeedSize)
	}
	copy(seed[:], b)
	return seed, nil
}

func cmdAddress(args []string) error {
	fs := flag.NewFlagSet("address", flag.ContinueOnError)
	seedFile := fs.String("seed-file", "", "path to file containing 32-byte ML-DSA-65 seed hex")
	if err := fs.Parse(args); err != nil {
		return err
	}
	seed, err := loadSeed(*seedFile)
	if err != nil {
		return err
	}
	pk, _ := mldsa65.NewKeyFromSeed(&seed)
	pkBytes, err := pk.MarshalBinary()
	if err != nil {
		return err
	}
	addr, err := pqtx.DerivePQAddress(pqtx.SchemeMLDSA65, pkBytes)
	if err != nil {
		return err
	}
	out := map[string]any{
		"scheme":         "ML-DSA-65",
		"sigScheme":      uint8(pqtx.SchemeMLDSA65),
		"publicKeyBytes": len(pkBytes),
		"address":        addr.EIP55(),
		"addressLower":   addr.Hex(),
		"context":        pqtx.Context,
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}

func cmdSign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	chainID := fs.Uint64("chain-id", pqtx.HanzoMainnetChainID, "EVM chain ID")
	nonce := fs.Uint64("nonce", 0, "sender nonce")
	maxPriorityFeeStr := fs.String("max-priority-fee", "1000000000", "max_priority_fee_per_gas in wei")
	maxFeeStr := fs.String("max-fee-per-gas", "30000000000", "max_fee_per_gas in wei")
	gasLimit := fs.Uint64("gas-limit", 5000000, "gas limit")
	toStr := fs.String("to", "", "20-byte recipient hex address (empty for CREATE)")
	valueStr := fs.String("value", "0", "value in wei")
	dataHex := fs.String("data", "", "calldata hex (0x-prefixed)")
	dataFile := fs.String("data-file", "", "file containing calldata hex")
	seedFile := fs.String("seed-file", "", "path to file containing 32-byte ML-DSA-65 seed hex")
	if err := fs.Parse(args); err != nil {
		return err
	}

	seed, err := loadSeed(*seedFile)
	if err != nil {
		return err
	}

	maxPriorityFee, ok := new(big.Int).SetString(*maxPriorityFeeStr, 0)
	if !ok {
		return fmt.Errorf("invalid max-priority-fee: %s", *maxPriorityFeeStr)
	}
	maxFee, ok := new(big.Int).SetString(*maxFeeStr, 0)
	if !ok {
		return fmt.Errorf("invalid max-fee-per-gas: %s", *maxFeeStr)
	}
	value, ok := new(big.Int).SetString(*valueStr, 0)
	if !ok {
		return fmt.Errorf("invalid value: %s", *valueStr)
	}

	var toPtr *pqtx.Address
	if strings.TrimSpace(*toStr) != "" {
		a, err := pqtx.ParseAddress(*toStr)
		if err != nil {
			return err
		}
		toPtr = &a
	}

	rawDataHex := *dataHex
	if *dataFile != "" {
		b, err := os.ReadFile(*dataFile)
		if err != nil {
			return fmt.Errorf("read data file: %w", err)
		}
		rawDataHex = strings.TrimSpace(string(b))
	}
	rawDataHex = strings.TrimPrefix(strings.TrimPrefix(rawDataHex, "0x"), "0X")
	var data []byte
	if rawDataHex != "" {
		data, err = hex.DecodeString(rawDataHex)
		if err != nil {
			return fmt.Errorf("decode data hex: %w", err)
		}
	}

	tx := pqtx.TxPq{
		ChainID:              *chainID,
		Nonce:                *nonce,
		MaxPriorityFeePerGas: maxPriorityFee,
		MaxFeePerGas:         maxFee,
		GasLimit:             *gasLimit,
		To:                   toPtr,
		Value:                value,
		Data:                 data,
		SigScheme:            pqtx.SchemeMLDSA65,
	}

	signed, err := tx.SignMLDSA65Seed(seed)
	if err != nil {
		return err
	}
	sender, err := signed.VerifyAndRecover()
	if err != nil {
		return fmt.Errorf("self-verify failed: %w", err)
	}
	raw, err := signed.Encoded2718()
	if err != nil {
		return err
	}
	sigHash, err := signed.Tx.SigningHash()
	if err != nil {
		return err
	}

	toOut := ""
	if signed.Tx.To != nil {
		toOut = signed.Tx.To.EIP55()
	}
	out := map[string]any{
		"type":         "0x50",
		"sigScheme":    uint8(signed.Tx.SigScheme),
		"context":      pqtx.Context,
		"chainId":      signed.Tx.ChainID,
		"nonce":        signed.Tx.Nonce,
		"to":           toOut,
		"gasLimit":     signed.Tx.GasLimit,
		"value":        signed.Tx.Value.String(),
		"sender":       sender.EIP55(),
		"signingHash":  sigHash.Hex(),
		"txHash":       signed.TxHash().Hex(),
		"rawByteLen":   len(raw),
		"rawTx":        "0x" + hex.EncodeToString(raw),
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	rawHex := fs.String("raw", "", "0x50-prefixed EIP-2718 raw transaction hex")
	rawFile := fs.String("raw-file", "", "file containing raw transaction hex")
	if err := fs.Parse(args); err != nil {
		return err
	}
	s := *rawHex
	if *rawFile != "" {
		b, err := os.ReadFile(*rawFile)
		if err != nil {
			return err
		}
		s = strings.TrimSpace(string(b))
	}
	s = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(s), "0x"), "0X")
	raw, err := hex.DecodeString(s)
	if err != nil {
		return fmt.Errorf("decode raw tx hex: %w", err)
	}
	signed, err := pqtx.Decode2718(raw)
	if err != nil {
		return err
	}
	sender, err := signed.VerifyAndRecover()
	if err != nil {
		return err
	}
	sigHash, err := signed.Tx.SigningHash()
	if err != nil {
		return err
	}
	toOut := ""
	if signed.Tx.To != nil {
		toOut = signed.Tx.To.EIP55()
	}
	out := map[string]any{
		"valid":       true,
		"type":        "0x50",
		"sigScheme":   uint8(signed.Tx.SigScheme),
		"context":     pqtx.Context,
		"chainId":     signed.Tx.ChainID,
		"nonce":       signed.Tx.Nonce,
		"to":          toOut,
		"gasLimit":    signed.Tx.GasLimit,
		"value":       signed.Tx.Value.String(),
		"dataBytes":   len(signed.Tx.Data),
		"sender":      sender.EIP55(),
		"signingHash": sigHash.Hex(),
		"txHash":      signed.TxHash().Hex(),
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}
