package pqringctx

import (
	"bytes"
	"encoding/binary"
	"math"
	"math/big"
	"testing"
)

func encodeCraftedVarInt(v uint64) []byte {
	var buf bytes.Buffer
	_ = WriteVarInt(&buf, v)
	return buf.Bytes()
}

func TestSerialization_BoundedVarIntAllocations(t *testing.T) {
	pp := Initialize(nil)
	hugeVarInt := encodeCraftedVarInt(math.MaxUint64)
	overLimitVarInt := encodeCraftedVarInt(MaxAllowedSliceLen + 1)

	for _, payload := range [][]byte{hugeVarInt, overLimitVarInt} {
		if _, err := pp.readPolyANTTVec(bytes.NewReader(payload)); err == nil {
			t.Fatal("readPolyANTTVec expected error on oversized VarInt")
		}
		if _, err := pp.readPolyAVecEta(bytes.NewReader(payload)); err == nil {
			t.Fatal("readPolyAVecEta expected error on oversized VarInt")
		}
		if _, err := pp.readPolyCNTTVec(bytes.NewReader(payload)); err == nil {
			t.Fatal("readPolyCNTTVec expected error on oversized VarInt")
		}
		if _, err := pp.readPolyCVecEta(bytes.NewReader(payload)); err == nil {
			t.Fatal("readPolyCVecEta expected error on oversized VarInt")
		}
		if _, err := pp.DeserializeRpulpProof(payload); err == nil {
			t.Fatal("DeserializeRpulpProof expected error on oversized VarInt")
		}
		if _, err := pp.DeserializeElrsSignature(payload); err == nil {
			t.Fatal("DeserializeElrsSignature expected error on oversized VarInt")
		}
		if _, err := pp.DeserializeTrTxWitness(payload); err == nil {
			t.Fatal("DeserializeTrTxWitness expected error on oversized VarInt")
		}
		if _, err := pp.deserializeTrTxInput(payload); err == nil {
			t.Fatal("deserializeTrTxInput expected error on oversized VarInt")
		}
		if _, err := pp.DeserializeTransferTx(payload, false); err == nil {
			t.Fatal("DeserializeTransferTx expected error on oversized VarInt")
		}

		// DeserializeCbTxWitnessJ1: chseed (0-len VarInt = 0x00) followed by oversized zs count
		j1Payload := append([]byte{0x00}, payload...)
		if _, err := pp.DeserializeCbTxWitnessJ1(j1Payload); err == nil {
			t.Fatal("DeserializeCbTxWitnessJ1 expected error on oversized VarInt")
		}

		// DeserializeCbTxWitnessJ2: b_hat (0-len VarInt = 0x00) followed by oversized c_hats count
		j2Payload := append([]byte{0x00}, payload...)
		if _, err := pp.DeserializeCbTxWitnessJ2(j2Payload); err == nil {
			t.Fatal("DeserializeCbTxWitnessJ2 expected error on oversized VarInt")
		}

		// DeserializeCoinbaseTx: 8-byte Vin followed by oversized outTxoNum
		cbPayload := make([]byte, 8+len(payload))
		binary.LittleEndian.PutUint64(cbPayload[:8], 1)
		copy(cbPayload[8:], payload)
		if _, err := pp.DeserializeCoinbaseTx(cbPayload, false); err == nil {
			t.Fatal("DeserializeCoinbaseTx expected error on oversized VarInt")
		}
	}
}

func TestRpulpProofSanityCheck_NilCmtZsEntry(t *testing.T) {
	pp := Initialize(nil)
	n := 2
	cWaves := make([]*PolyCNTT, n)
	for i := 0; i < n; i++ {
		cWaves[i] = pp.NewZeroPolyCNTT()
	}
	cmtZs := make([][]*PolyCVec, pp.paramK)
	for tIdx := 0; tIdx < pp.paramK; tIdx++ {
		cmtZs[tIdx] = make([]*PolyCVec, n)
		for i := 0; i < n; i++ {
			cmtZs[tIdx][i] = pp.NewPolyCVec(pp.paramLC)
		}
	}
	// Set one inner entry to nil; previously this panicked with nil pointer dereference.
	cmtZs[0][1] = nil

	zs := make([]*PolyCVec, pp.paramK)
	for tIdx := 0; tIdx < pp.paramK; tIdx++ {
		zs[tIdx] = pp.NewPolyCVec(pp.paramLC)
	}

	prf := &RpulpProofMLP{
		rpUlpType: RpUlpTypeL0Rn,
		nL:        0,
		nR:        uint8(n),
		c_waves:   cWaves,
		c_hat_g:   pp.NewZeroPolyCNTT(),
		psi:       pp.NewZeroPolyCNTT(),
		phi:       pp.NewZeroPolyCNTT(),
		chseed:    make([]byte, HashOutputBytesLen),
		cmt_zs:    cmtZs,
		zs:        zs,
	}

	if pp.RpulpProofSanityCheck(prf) {
		t.Fatal("expected RpulpProofSanityCheck to return false when cmt_zs[0][1] is nil")
	}
}

func TestMessageSignature_BoundsNilAndNoMutation(t *testing.T) {
	pp := Initialize(nil)

	if _, err := pp.MessageSignatureSign([]byte("hello"), []byte{1, 2, 3}); err == nil {
		t.Fatal("expected error for short cryptoSpendSecretKey")
	}
	if err := pp.MessageSignatureVerify([]byte("hello"), nil); err == nil {
		t.Fatal("expected error for nil MessageSignature")
	}
	if err := pp.MessageSignatureVerify([]byte("hello"), &MessageSignature{nonce: make([]byte, 64)}); err == nil {
		t.Fatal("expected error for nil apk/simpleSig")
	}
	if err := pp.MessageSignatureVerify([]byte("hello"), &MessageSignature{
		apk:       &AddressPublicKeyForSingle{},
		simpleSig: &SimpleSignatureMLP{},
		nonce:     []byte{1, 2, 3},
	}); err == nil {
		t.Fatal("expected error for invalid nonce length")
	}
	if err := pp.MessageSignatureMatch(nil, []byte{1}); err == nil {
		t.Fatal("expected error for nil MessageSignature")
	}
	if err := pp.MessageSignatureMatch(&MessageSignature{}, []byte{1, 2, 3}); err == nil {
		t.Fatal("expected error for nil apk and short coinAddress")
	}

	// Generate a valid PKHSingle keypair and test sign/verify/match + no backing array mutation.
	seed := RandomBytes(pp.paramKeyGenSeedBytesLen)
	detectorSeed := RandomBytes(pp.paramKeyGenSeedBytesLen)
	publicRand := RandomBytes(pp.paramKeyGenPublicRandBytesLen)
	coinAddr, coinSpendSK, err := pp.CoinAddressKeyForPKHSingleGen(seed, detectorSeed, publicRand, CoinAddressTypePublicKeyHashForSingle)
	if err != nil {
		t.Fatalf("CoinAddressKeyForPKHSingleGen failed: %v", err)
	}
	cryptoSpendSK := append(make([]byte, 5), coinSpendSK...)

	backing := make([]byte, 4, 128)
	copy(backing, "test")
	sentinel := bytes.Repeat([]byte{0xAA}, 124)
	copy(backing[:cap(backing)][4:], sentinel)

	sig, err := pp.MessageSignatureSign(backing, cryptoSpendSK)
	if err != nil {
		t.Fatalf("MessageSignatureSign failed: %v", err)
	}
	if !bytes.Equal(backing[:cap(backing)][4:], sentinel) {
		t.Fatal("MessageSignatureSign mutated caller's message backing array")
	}

	if err := pp.MessageSignatureVerify(backing, sig); err != nil {
		t.Fatalf("MessageSignatureVerify failed: %v", err)
	}
	if !bytes.Equal(backing[:cap(backing)][4:], sentinel) {
		t.Fatal("MessageSignatureVerify mutated caller's message backing array")
	}

	if err := pp.MessageSignatureMatch(sig, coinAddr); err != nil {
		t.Fatalf("MessageSignatureMatch failed: %v", err)
	}
}

func TestFilterWithBound_ByteAlignedNoOOB(t *testing.T) {
	// bitNumPerSample == 16 (% 8 == 0), bitCur == 0, exact buffer length 6 bytes (3 samples).
	buf := []byte{0x01, 0x00, 0x02, 0x00, 0x03, 0x00}
	got := filterWithBound(buf, 3, 16, 100)
	if len(got) != 3 || got[0] != 1 || got[1] != 2 || got[2] != 3 {
		t.Fatalf("unexpected filterWithBound result: %v", got)
	}

	// bitNumPerSample == 8 (% 8 == 0), exact buffer length 2 bytes.
	buf8 := []byte{0x05, 0x09}
	got8 := filterWithBound(buf8, 2, 8, 10)
	if len(got8) != 2 || got8[0] != 5 || got8[1] != 9 {
		t.Fatalf("unexpected filterWithBound 8-bit result: %v", got8)
	}
}

func refMulModReduceBig(a, b, q int64) int64 {
	bigQ := big.NewInt(q)
	var x, y, z big.Int
	x.SetInt64(a)
	y.SetInt64(b)
	z.Mul(&x, &y)
	z.Mod(&z, bigQ)
	return reduceInt64(z.Int64(), q)
}

func TestLatticeArithmetic_BigIntEquivalence(t *testing.T) {
	pp := Initialize(nil)

	// Test PolyCNTTAdd, PolyCNTTSub, PolyCNTTMul, PolyCNTTVecInnerProduct
	vecLenC := 4
	vecCA := pp.NewPolyCNTTVec(vecLenC)
	vecCB := pp.NewPolyCNTTVec(vecLenC)
	for i := 0; i < vecLenC; i++ {
		cA, err := pp.randomDcIntegersInQc(nil)
		if err != nil {
			t.Fatal(err)
		}
		cB, err := pp.randomDcIntegersInQc(nil)
		if err != nil {
			t.Fatal(err)
		}
		vecCA.polyCNTTs[i] = &PolyCNTT{coeffs: cA}
		vecCB.polyCNTTs[i] = &PolyCNTT{coeffs: cB}
	}
	// Inject boundary coefficients
	vecCA.polyCNTTs[0].coeffs[0] = (pp.paramQC - 1) >> 1
	vecCB.polyCNTTs[0].coeffs[0] = (pp.paramQC - 1) >> 1
	vecCA.polyCNTTs[0].coeffs[1] = -((pp.paramQC - 1) >> 1)
	vecCB.polyCNTTs[0].coeffs[1] = (pp.paramQC - 1) >> 1
	vecCA.polyCNTTs[0].coeffs[2] = 0
	vecCB.polyCNTTs[0].coeffs[2] = -((pp.paramQC - 1) >> 1)

	sumC := pp.PolyCNTTAdd(vecCA.polyCNTTs[0], vecCB.polyCNTTs[0])
	diffC := pp.PolyCNTTSub(vecCA.polyCNTTs[0], vecCB.polyCNTTs[0])
	prodC := pp.PolyCNTTMul(vecCA.polyCNTTs[0], vecCB.polyCNTTs[0])
	bigQC := big.NewInt(pp.paramQC)
	for j := 0; j < pp.paramDC; j++ {
		a, b := vecCA.polyCNTTs[0].coeffs[j], vecCB.polyCNTTs[0].coeffs[j]
		var ta, tb, tz big.Int
		ta.SetInt64(a)
		tb.SetInt64(b)
		tz.Add(&ta, &tb).Mod(&tz, bigQC)
		if want := reduceInt64(tz.Int64(), pp.paramQC); sumC.coeffs[j] != want {
			t.Fatalf("PolyCNTTAdd[%d]: got %d, want %d", j, sumC.coeffs[j], want)
		}
		tz.Sub(&ta, &tb).Mod(&tz, bigQC)
		if want := reduceInt64(tz.Int64(), pp.paramQC); diffC.coeffs[j] != want {
			t.Fatalf("PolyCNTTSub[%d]: got %d, want %d", j, diffC.coeffs[j], want)
		}
		if want := refMulModReduceBig(a, b, pp.paramQC); prodC.coeffs[j] != want {
			t.Fatalf("PolyCNTTMul[%d]: got %d, want %d", j, prodC.coeffs[j], want)
		}
	}

	ipC := pp.PolyCNTTVecInnerProduct(vecCA, vecCB, vecLenC)
	wantIPC := pp.NewZeroPolyCNTT()
	for i := 0; i < vecLenC; i++ {
		wantIPC = pp.PolyCNTTAdd(wantIPC, pp.PolyCNTTMul(vecCA.polyCNTTs[i], vecCB.polyCNTTs[i]))
	}
	if !pp.PolyCNTTEqualCheck(ipC, wantIPC) {
		t.Fatal("PolyCNTTVecInnerProduct mismatch against PolyCNTTAdd/Mul")
	}

	// Test PolyANTTAdd, PolyANTTSub, PolyANTTMul, PolyANTTVecInnerProduct
	vecLenA := 4
	vecAA := pp.NewPolyANTTVec(vecLenA)
	vecAB := pp.NewPolyANTTVec(vecLenA)
	for i := 0; i < vecLenA; i++ {
		cA, err := pp.randomDaIntegersInQa(nil)
		if err != nil {
			t.Fatal(err)
		}
		cB, err := pp.randomDaIntegersInQa(nil)
		if err != nil {
			t.Fatal(err)
		}
		vecAA.polyANTTs[i] = &PolyANTT{coeffs: cA}
		vecAB.polyANTTs[i] = &PolyANTT{coeffs: cB}
	}
	vecAA.polyANTTs[0].coeffs[0] = (pp.paramQA - 1) >> 1
	vecAB.polyANTTs[0].coeffs[0] = -((pp.paramQA - 1) >> 1)

	sumA := pp.PolyANTTAdd(vecAA.polyANTTs[0], vecAB.polyANTTs[0])
	diffA := pp.PolyANTTSub(vecAA.polyANTTs[0], vecAB.polyANTTs[0])
	bigQA := big.NewInt(pp.paramQA)
	for j := 0; j < pp.paramDA; j++ {
		a, b := vecAA.polyANTTs[0].coeffs[j], vecAB.polyANTTs[0].coeffs[j]
		var ta, tb, tz big.Int
		ta.SetInt64(a)
		tb.SetInt64(b)
		tz.Add(&ta, &tb).Mod(&tz, bigQA)
		if want := reduceInt64(tz.Int64(), pp.paramQA); sumA.coeffs[j] != want {
			t.Fatalf("PolyANTTAdd[%d]: got %d, want %d", j, sumA.coeffs[j], want)
		}
		tz.Sub(&ta, &tb).Mod(&tz, bigQA)
		if want := reduceInt64(tz.Int64(), pp.paramQA); diffA.coeffs[j] != want {
			t.Fatalf("PolyANTTSub[%d]: got %d, want %d", j, diffA.coeffs[j], want)
		}
	}

	ipA := pp.PolyANTTVecInnerProduct(vecAA, vecAB, vecLenA)
	wantIPA := pp.NewZeroPolyANTT()
	for i := 0; i < vecLenA; i++ {
		wantIPA = pp.PolyANTTAdd(wantIPA, pp.PolyANTTMul(vecAA.polyANTTs[i], vecAB.polyANTTs[i]))
	}
	if !pp.PolyANTTEqualCheck(ipA, wantIPA) {
		t.Fatal("PolyANTTVecInnerProduct mismatch against PolyANTTAdd/Mul")
	}
}

func BenchmarkPolyANTTAdd(b *testing.B) {
	pp := Initialize(nil)
	cA, _ := pp.randomDaIntegersInQa(nil)
	cB, _ := pp.randomDaIntegersInQa(nil)
	pA := &PolyANTT{coeffs: cA}
	pB := &PolyANTT{coeffs: cB}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = pp.PolyANTTAdd(pA, pB)
	}
}

func BenchmarkPolyANTTMul(b *testing.B) {
	pp := Initialize(nil)
	cA, _ := pp.randomDaIntegersInQa(nil)
	cB, _ := pp.randomDaIntegersInQa(nil)
	pA := &PolyANTT{coeffs: cA}
	pB := &PolyANTT{coeffs: cB}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = pp.PolyANTTMul(pA, pB)
	}
}

func BenchmarkPolyANTTVecInnerProduct(b *testing.B) {
	pp := Initialize(nil)
	vecLen := pp.paramLA
	vA := pp.NewPolyANTTVec(vecLen)
	vB := pp.NewPolyANTTVec(vecLen)
	for i := 0; i < vecLen; i++ {
		cA, _ := pp.randomDaIntegersInQa(nil)
		cB, _ := pp.randomDaIntegersInQa(nil)
		vA.polyANTTs[i] = &PolyANTT{coeffs: cA}
		vB.polyANTTs[i] = &PolyANTT{coeffs: cB}
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = pp.PolyANTTVecInnerProduct(vA, vB, vecLen)
	}
}

func BenchmarkPolyCNTTAdd(b *testing.B) {
	pp := Initialize(nil)
	cA, _ := pp.randomDcIntegersInQc(nil)
	cB, _ := pp.randomDcIntegersInQc(nil)
	pA := &PolyCNTT{coeffs: cA}
	pB := &PolyCNTT{coeffs: cB}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = pp.PolyCNTTAdd(pA, pB)
	}
}

func BenchmarkPolyCNTTMul(b *testing.B) {
	pp := Initialize(nil)
	cA, _ := pp.randomDcIntegersInQc(nil)
	cB, _ := pp.randomDcIntegersInQc(nil)
	pA := &PolyCNTT{coeffs: cA}
	pB := &PolyCNTT{coeffs: cB}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = pp.PolyCNTTMul(pA, pB)
	}
}

func BenchmarkPolyCNTTVecInnerProduct(b *testing.B) {
	pp := Initialize(nil)
	vecLen := pp.paramLC
	vA := pp.NewPolyCNTTVec(vecLen)
	vB := pp.NewPolyCNTTVec(vecLen)
	for i := 0; i < vecLen; i++ {
		cA, _ := pp.randomDcIntegersInQc(nil)
		cB, _ := pp.randomDcIntegersInQc(nil)
		vA.polyCNTTs[i] = &PolyCNTT{coeffs: cA}
		vB.polyCNTTs[i] = &PolyCNTT{coeffs: cB}
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = pp.PolyCNTTVecInnerProduct(vA, vB, vecLen)
	}
}
