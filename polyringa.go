package pqringctx

import (
	"log"
	"math/big"
)

type PolyA struct {
	coeffs []int64
}
type PolyANTT struct {
	coeffs []int64
}

type PolyAVec struct {
	polyAs []*PolyA
}
type PolyANTTVec struct {
	polyANTTs []*PolyANTT
}

// NewPolyA
// reviewed by Alice, 2024.06.18
func (pp *PublicParameter) NewPolyA() *PolyA {
	return &PolyA{coeffs: make([]int64, pp.paramDA)}
}

// NewZeroPolyA
// reviewed by Alice, 2024.06.18
func (pp *PublicParameter) NewZeroPolyA() *PolyA {
	rst := &PolyA{coeffs: make([]int64, pp.paramDA)}
	for i := 0; i < pp.paramDA; i++ {
		rst.coeffs[i] = 0
	}
	return rst
}

// NewPolyANTT
// reviewed by Alice, 2024.06.18
func (pp *PublicParameter) NewPolyANTT() *PolyANTT {
	return &PolyANTT{coeffs: make([]int64, pp.paramDA)}
}

// NewZeroPolyANTT
// reviewed by Alice, 2024.06.18
func (pp *PublicParameter) NewZeroPolyANTT() *PolyANTT {
	rst := &PolyANTT{coeffs: make([]int64, pp.paramDA)}
	for i := 0; i < pp.paramDA; i++ {
		rst.coeffs[i] = 0
	}
	return rst
}

// infNorm
// reviewed by Alice, 2024.06.18
func (polyA *PolyA) infNorm() (infNorm int64) {
	rst := int64(0)
	for _, coeff := range polyA.coeffs {
		if coeff > rst {
			rst = coeff
		} else if coeff < 0 && -coeff > rst {
			rst = -coeff
		}
	}
	return rst
}

// infNorm
// reviewed by Alice, 2024.06.18
func (polyAVec *PolyAVec) infNorm() (infNorm int64) {
	rst := int64(0)
	for _, polyA := range polyAVec.polyAs {
		tmp := polyA.infNorm()
		if tmp > rst {
			rst = tmp
		}
	}

	return rst
}

func (pp *PublicParameter) NTTPolyA(polyA *PolyA) *PolyANTT {
	//	NTT
	zetaAOrder := pp.paramZetaAOrder
	slotNum := zetaAOrder / 2 //	will factor to irreducible factors
	segNum := 1
	segLen := pp.paramDA
	factors := make([]int, 1)
	factors[0] = slotNum / 2

	coeffs := make([]int64, pp.paramDA)
	//for i := 0; i < pp.paramDA; i++ {
	//	coeffs[i] = polyA.coeffs[i]
	//}
	copy(coeffs, polyA.coeffs)

	var qaBig, tmp, tmp1, tmp2, zetaTmp big.Int
	qaBig.SetInt64(pp.paramQA)
	for {
		segLenHalf := segLen / 2
		for k := 0; k < segNum; k++ {
			zetaTmp.SetInt64(pp.paramZetasA[factors[k]])
			for i := 0; i < segLenHalf; i++ {
				//	X^2 - Y^2 = (X+Y)(X-Y)
				//				tmp := int64(coeffs[k*segLen+i+segLenHalf]) * zetas[factors[k]]
				tmp.SetInt64(coeffs[k*segLen+i+segLenHalf])
				tmp.Mul(&tmp, &zetaTmp)
				tmp.Mod(&tmp, &qaBig)
				//				tmp1 := reduceToQc(int64(coeffs[k*segLen+i]) - tmp)
				//				tmp2 := reduceToQc(int64(coeffs[k*segLen+i]) + tmp)
				tmp1.SetInt64(coeffs[k*segLen+i])
				tmp2.SetInt64(coeffs[k*segLen+i])
				tmp1.Sub(&tmp1, &tmp)
				tmp2.Add(&tmp2, &tmp)
				tmp1.Mod(&tmp1, &qaBig)
				tmp2.Mod(&tmp2, &qaBig)
				//				coeffs[k*segLen+i] = tmp1
				//				coeffs[k*segLen+i+segLenHalf] = tmp2
				coeffs[k*segLen+i] = reduceInt64(tmp1.Int64(), pp.paramQA)
				coeffs[k*segLen+i+segLenHalf] = reduceInt64(tmp2.Int64(), pp.paramQA)
			}
		}
		segNum = segNum << 1
		segLen = segLen >> 1
		if segNum == slotNum {
			break
		}

		tmpFactors := make([]int, 2*len(factors))
		for i := 0; i < len(factors); i++ {
			tmpFactors[2*i] = (factors[i] + slotNum) / 2
			tmpFactors[2*i+1] = factors[i] / 2
		}
		factors = tmpFactors
	}

	//	factors: 7, 3, 5, 1
	//if pp.paramNTTAFactors == nil {
	//	pp.paramNTTAFactors = make([]int, 2*len(factors))
	//	for i := 0; i < len(factors); i++ {
	//		pp.paramNTTAFactors[2*i] = factors[i] + slotNum
	//		pp.paramNTTAFactors[2*i+1] = factors[i]
	//	}
	//}
	//	finalFactors: 15,7, 11,3, 13,5, 9,1

	//rst := pp.NewPolyANTT()
	//for i := 0; i < pp.paramDA; i++ {
	//	rst.coeffs[i] = coeffs[i]
	//}
	//return rst

	return &PolyANTT{coeffs}
}

func (pp *PublicParameter) NTTInvPolyA(polyANTT *PolyANTT) (polyA *PolyA) {
	// NTT Inverse
	zetaAOrder := pp.paramZetaAOrder
	slotNum := zetaAOrder / 2 //	have been factored to irreducible factors
	segNum := slotNum
	segLen := pp.paramDA / segNum
	//factors := pp.paramNTTAFactors
	factors := make([]int, len(pp.paramNTTAFactors))
	copy(factors, pp.paramNTTAFactors)

	nttCoeffs := make([]int64, pp.paramDA)
	//for i := 0; i < pp.paramDA; i++ {
	//	nttCoeffs[i] = polyANTT.nttCoeffs[i]
	//}
	copy(nttCoeffs, polyANTT.coeffs)

	// twoInv := int64((pp.paramQC+1)/2) - int64(pp.paramQC)
	var qaBig, twoInv, tmp1, tmp2, tmpZetaInv big.Int
	qaBig.SetInt64(pp.paramQA)
	twoInv.SetInt64((pp.paramQA+1)/2 - pp.paramQA)

	for {
		segLenDouble := segLen * 2

		for k := 0; k < segNum/2; k++ {
			tmpZetaInv.SetInt64(pp.paramZetasA[zetaAOrder-factors[k]])
			for i := 0; i < segLen; i++ {
				//				tmp1 := reduceToQc(pp.reduceInt64(int64(nttCoeffs[k*segLenDouble+i+segLen])+int64(nttCoeffs[k*segLenDouble+i])) * twoInv)
				//				nttCoeffs[k*segLenDouble+i] = tmp1
				tmp1.SetInt64(nttCoeffs[k*segLenDouble+i+segLen] + nttCoeffs[k*segLenDouble+i])
				tmp1.Mul(&tmp1, &twoInv)
				tmp1.Mod(&tmp1, &qaBig)
				//				tmp2 := reduceToQc(pp.reduceInt64(pp.reduceInt64(int64(nttCoeffs[k*segLenDouble+i+segLen])-int64(nttCoeffs[k*segLenDouble+i]))*twoInv) * zetas[2*pp.paramDC-factors[k]])
				//				nttCoeffs[k*segLenDouble+i+segLen] = tmp2
				tmp2.SetInt64(nttCoeffs[k*segLenDouble+i+segLen] - nttCoeffs[k*segLenDouble+i])
				tmp2.Mul(&tmp2, &twoInv)
				tmp2.Mod(&tmp2, &qaBig)
				tmp2.Mul(&tmp2, &tmpZetaInv)
				tmp2.Mod(&tmp2, &qaBig)

				nttCoeffs[k*segLenDouble+i] = reduceInt64(tmp1.Int64(), pp.paramQA)
				nttCoeffs[k*segLenDouble+i+segLen] = reduceInt64(tmp2.Int64(), pp.paramQA)
			}
		}
		segNum = segNum >> 1
		segLen = segLen << 1
		if segNum == 1 {
			break
		}

		tmpFactors := make([]int, len(factors)/2)
		for i := 0; i < len(tmpFactors); i++ {
			tmpFactors[i] = factors[2*i+1] * 2
		}
		factors = tmpFactors
	}

	//rst := pp.NewPolyA()
	//for i := 0; i < pp.paramDA; i++ {
	//	rst.nttCoeffs[i] = nttCoeffs[i]
	//}
	//return rst

	return &PolyA{nttCoeffs}
}

// NewPolyAVec
// reviewed by Alice, 2024.06.18
func (pp *PublicParameter) NewPolyAVec(vecLen int) *PolyAVec {
	polys := make([]*PolyA, vecLen)
	for i := 0; i < vecLen; i++ {
		polys[i] = pp.NewPolyA()
	}
	return &PolyAVec{polyAs: polys}
}

// NewPolyANTTVec
// reviewed by Alice, 2024.06.18
func (pp *PublicParameter) NewPolyANTTVec(vecLen int) *PolyANTTVec {
	polyNTTs := make([]*PolyANTT, vecLen)
	for i := 0; i < vecLen; i++ {
		polyNTTs[i] = pp.NewPolyANTT()
	}
	return &PolyANTTVec{polyANTTs: polyNTTs}
}

// NewZeroPolyANTTVec
// reviewed by Alice, 2024.06.18
func (pp *PublicParameter) NewZeroPolyANTTVec(vecLen int) *PolyANTTVec {
	polyANTTs := make([]*PolyANTT, vecLen)
	for i := 0; i < vecLen; i++ {
		polyANTTs[i] = pp.NewZeroPolyANTT()
	}
	return &PolyANTTVec{polyANTTs}
}

// NTTPolyAVec
// reviewed by Alice, 2024.06.18
func (pp *PublicParameter) NTTPolyAVec(polyAVec *PolyAVec) *PolyANTTVec {
	if polyAVec == nil {
		return nil
	}

	rst := pp.NewPolyANTTVec(len(polyAVec.polyAs))

	for i := 0; i < len(polyAVec.polyAs); i++ {
		rst.polyANTTs[i] = pp.NTTPolyA(polyAVec.polyAs[i])
	}

	return rst
}

// NTTInvPolyAVec
// reviewed by Alice, 2024.06.18
func (pp *PublicParameter) NTTInvPolyAVec(polyANTTVec *PolyANTTVec) (polyAVec *PolyAVec) {
	if polyANTTVec == nil {
		return nil
	}

	rst := pp.NewPolyAVec(len(polyANTTVec.polyANTTs))

	for i := 0; i < len(polyANTTVec.polyANTTs); i++ {
		rst.polyAs[i] = pp.NTTInvPolyA(polyANTTVec.polyANTTs[i])
	}

	return rst
}

// PolyANTTAdd
// reviewed by Alice, 2024.06.18
// todo: review
func (pp *PublicParameter) PolyANTTAdd(a *PolyANTT, b *PolyANTT) (r *PolyANTT) {
	if len(a.coeffs) != pp.paramDA || len(b.coeffs) != pp.paramDA {
		log.Panic("PolyANTTAdd: the length of the input polyANTT is not paramDA")
	}

	rst := pp.NewPolyANTT()
	q := pp.paramQA
	for i := 0; i < pp.paramDA; i++ {
		rst.coeffs[i] = addModReduceInt64(a.coeffs[i], b.coeffs[i], q)
	}
	return rst
}

// PolyANTTSub
// reviewed by Alice, 2024.06.18
// todo: review
func (pp *PublicParameter) PolyANTTSub(a *PolyANTT, b *PolyANTT) (r *PolyANTT) {
	if len(a.coeffs) != pp.paramDA || len(b.coeffs) != pp.paramDA {
		log.Panic("PolyANTTSub: the length of the input polyANTT is not paramDA")
	}

	rst := pp.NewPolyANTT()
	q := pp.paramQA
	for i := 0; i < pp.paramDA; i++ {
		rst.coeffs[i] = subModReduceInt64(a.coeffs[i], b.coeffs[i], q)
	}
	return rst
}

// karatsubaScratch holds reusable buffers for PolyANTTMul and PolyANTTVecInnerProduct.
type karatsubaScratch struct {
	res  []int64
	f0p1 []int64
	g0p1 []int64
	f0g0 []int64
	f1g1 []int64
}

func newKaratsubaScratch(n int) karatsubaScratch {
	return karatsubaScratch{
		res:  make([]int64, 4*n),
		f0p1: make([]int64, n),
		g0p1: make([]int64, n),
		f0g0: make([]int64, 2*n),
		f1g1: make([]int64, 2*n),
	}
}

// mulKaratsubaInto computes F*G (where len(a)==len(b)==2*n) into sc.res without allocations.
func mulKaratsubaInto(a, b []int64, n int, q int64, sc *karatsubaScratch) {
	f0 := a[:n]
	f1 := a[n : 2*n]
	g0 := b[:n]
	g1 := b[n : 2*n]

	res := sc.res
	f0g0 := sc.f0g0
	f1g1 := sc.f1g1
	f0p1 := sc.f0p1
	g0p1 := sc.g0p1

	for i := range res {
		res[i] = 0
	}
	for i := range f0g0 {
		f0g0[i] = 0
		f1g1[i] = 0
	}

	for i := 0; i < n; i++ {
		f0i := f0[i]
		f1i := f1[i]
		for j := 0; j < n; j++ {
			f0g0[i+j] = addModReduceInt64(f0g0[i+j], mulModReduceInt64(f0i, g0[j], q), q)
			f1g1[i+j] = addModReduceInt64(f1g1[i+j], mulModReduceInt64(f1i, g1[j], q), q)
		}
	}
	for i := 0; i < 2*n; i++ {
		res[i] = addModReduceInt64(res[i], f0g0[i], q)
		res[i+2*n] = addModReduceInt64(res[i+2*n], f1g1[i], q)
		f0g0[i] = addModReduceInt64(f0g0[i], f1g1[i], q)
		f1g1[i] = 0
	}
	for i := 0; i < n; i++ {
		f0p1[i] = addModReduceInt64(f0[i], f1[i], q)
		g0p1[i] = addModReduceInt64(g0[i], g1[i], q)
	}
	for i := 0; i < n; i++ {
		f0p1i := f0p1[i]
		for j := 0; j < n; j++ {
			f1g1[i+j] = addModReduceInt64(f1g1[i+j], mulModReduceInt64(f0p1i, g0p1[j], q), q)
		}
	}
	for i := 0; i < 2*n; i++ {
		f1g1[i] = subModReduceInt64(f1g1[i], f0g0[i], q)
		res[i+n] = addModReduceInt64(res[i+n], f1g1[i], q)
	}
}

func (pp *PublicParameter) polyANTTMulAddInto(dst, a, b []int64, add bool, sc *karatsubaScratch) {
	groupSize := 2 * pp.paramDA / pp.paramZetaAOrder
	groupNum := pp.paramDA / groupSize
	halfGroup := groupSize / 2
	halfZetaOrder := pp.paramZetaAOrder / 2
	q := pp.paramQA

	for i := 0; i < groupNum; i++ {
		base := i * groupSize
		left := a[base : base+groupSize]
		right := b[base : base+groupSize]
		mulKaratsubaInto(left, right, halfGroup, q, sc)

		zetaIdx := pp.paramNTTAFactors[i>>1]
		if i&1 == 0 {
			zetaIdx += halfZetaOrder
		}
		zeta := pp.paramZetasA[zetaIdx]

		tr := sc.res
		for j := 0; j < groupSize; j++ {
			prod := mulModReduceInt64(tr[j+groupSize], zeta, q)
			val := addModReduceInt64(tr[j], prod, q)
			if add {
				dst[base+j] = addModReduceInt64(dst[base+j], val, q)
			} else {
				dst[base+j] = val
			}
		}
	}
}

func (pp *PublicParameter) PolyANTTMul(a *PolyANTT, b *PolyANTT) *PolyANTT {
	if len(a.coeffs) != pp.paramDA || len(b.coeffs) != pp.paramDA {
		log.Panic("PolyANTTMul: the length of the input polyANTT is not paramDA")
	}
	rst := pp.NewPolyANTT()
	groupSize := 2 * pp.paramDA / pp.paramZetaAOrder
	sc := newKaratsubaScratch(groupSize / 2)
	pp.polyANTTMulAddInto(rst.coeffs, a.coeffs, b.coeffs, false, &sc)
	return rst
}

// PolyANTTVecAdd
// reviewed by Alice, 2024.06.18
func (pp *PublicParameter) PolyANTTVecAdd(a *PolyANTTVec, b *PolyANTTVec, vecLen int) (r *PolyANTTVec) {
	if len(a.polyANTTs) != vecLen || len(b.polyANTTs) != vecLen {
		log.Panic("PolyANTTVecAdd: the length of the input vector not equal to specific length")
	}
	var rst = pp.NewPolyANTTVec(vecLen)
	for i := 0; i < vecLen; i++ {
		rst.polyANTTs[i] = pp.PolyANTTAdd(a.polyANTTs[i], b.polyANTTs[i])
	}
	return rst
}

// PolyANTTVecSub
// reviewed by Alice, 2024.06.18
func (pp *PublicParameter) PolyANTTVecSub(a *PolyANTTVec, b *PolyANTTVec, vecLen int) (r *PolyANTTVec) {
	if len(a.polyANTTs) != vecLen || len(b.polyANTTs) != vecLen {
		log.Panic("PolyANTTVecSub: the length of the input vector not equal to specific length")
	}
	var rst = pp.NewPolyANTTVec(vecLen)
	for i := 0; i < vecLen; i++ {
		rst.polyANTTs[i] = pp.PolyANTTSub(a.polyANTTs[i], b.polyANTTs[i])
	}
	return rst
}

// PolyANTTVecInnerProduct
// reviewed by Alice, 2024.06.18
func (pp *PublicParameter) PolyANTTVecInnerProduct(a *PolyANTTVec, b *PolyANTTVec, vecLen int) (r *PolyANTT) {
	if len(a.polyANTTs) != vecLen || len(b.polyANTTs) != vecLen {
		log.Panic("PolyANTTVecInnerProduct: the length of the input vector not equal to specific length")
	}
	rst := pp.NewZeroPolyANTT()
	if vecLen == 0 {
		return rst
	}
	groupSize := 2 * pp.paramDA / pp.paramZetaAOrder
	sc := newKaratsubaScratch(groupSize / 2)
	for i := 0; i < vecLen; i++ {
		ac := a.polyANTTs[i].coeffs
		bc := b.polyANTTs[i].coeffs
		if len(ac) != pp.paramDA || len(bc) != pp.paramDA {
			log.Panic("PolyANTTMul: the length of the input polyANTT is not paramDA")
		}
		pp.polyANTTMulAddInto(rst.coeffs, ac, bc, i > 0, &sc)
	}
	return rst
}

// PolyANTTMatrixMulVector
// reviewed by Alice, 2024.06.18
func (pp *PublicParameter) PolyANTTMatrixMulVector(M []*PolyANTTVec, vec *PolyANTTVec, rowNum int, vecLen int) (r *PolyANTTVec) {
	if len(M) != rowNum {
		log.Panic("PolyANTTMatrixMulVector: the row length of the input matrix not equal to specific length")
	}
	rst := pp.NewPolyANTTVec(rowNum)

	for i := 0; i < rowNum; i++ {
		rst.polyANTTs[i] = pp.PolyANTTVecInnerProduct(M[i], vec, vecLen)
	}

	return rst
}

// PolyANTTVecScaleMul
// reviewed by Alice, 2024.06.18
func (pp *PublicParameter) PolyANTTVecScaleMul(polyANTTScale *PolyANTT, polyANTTVec *PolyANTTVec, vecLen int) (r *PolyANTTVec) {
	if polyANTTScale == nil || polyANTTVec == nil {
		return nil
	}
	if vecLen > len(polyANTTVec.polyANTTs) {
		log.Panic("PolyANTTVecScaleMul: vecLen is bigger than the length of polyANTTVec")
	}

	rst := pp.NewPolyANTTVec(vecLen)
	for i := 0; i < vecLen; i++ {
		rst.polyANTTs[i] = pp.PolyANTTMul(polyANTTScale, polyANTTVec.polyANTTs[i])
	}
	return rst
}

// MulKaratsuba performs vector multiplication with split
// F -> F[0] + F[1]x^n
// G-> G[0] + G[1]x^n
// F*G = F[0]G[0]+(F[0]G[1]+F[1]G[0])x^n+F[1]G[1]x^(2n)
//
//	= F[0]G[0]+{(F[0]+F[1])(G[0]+G[1])-F[0]G[0]-F[1]G[1]}x^n+F[1]G[1]x^(2n)
//
// F[0]+F[1],G[0]+G[1],F[0]G[0],F[1]G[1] as intermediate variables
// It uses several addition/subtraction to substitute  multiplication
func (pp *PublicParameter) MulKaratsuba(a, b []int64, n int) []int64 {
	if len(a) != 2*n || len(b) != 2*n {
		log.Fatal("MulKaratsuba() called by array with invalid length")
	}
	sc := newKaratsubaScratch(n)
	mulKaratsubaInto(a, b, n, pp.paramQA, &sc)
	return sc.res
}

// PolyANTTVecEqualCheck
// reviewed by Alice, 2024.06.18
func (pp *PublicParameter) PolyANTTVecEqualCheck(a *PolyANTTVec, b *PolyANTTVec) (eq bool) {
	if a == nil || b == nil {
		return false
	}

	if a.polyANTTs == nil || b.polyANTTs == nil {
		return false
	}

	if len(a.polyANTTs) != len(b.polyANTTs) {
		return false
	}

	for i := 0; i < len(a.polyANTTs); i++ {
		if pp.PolyANTTEqualCheck(a.polyANTTs[i], b.polyANTTs[i]) != true {
			return false
		}
	}

	return true
}

// PolyANTTEqualCheck checks whether the input two PolyANTTs are equal.
// reviewed by Alice, 2024.06.18
func (pp *PublicParameter) PolyANTTEqualCheck(a *PolyANTT, b *PolyANTT) (eq bool) {
	if a == nil || b == nil {
		return false
	}

	if len(a.coeffs) != pp.paramDA || len(b.coeffs) != pp.paramDA {
		return false
	}

	for i := 0; i < pp.paramDA; i++ {
		if a.coeffs[i] != b.coeffs[i] {
			return false
		}
	}

	return true
}

// sanity check functions	begin

// PolyASanityCheck checks whether the input PolyA is well-form:
// (1) not nil
// (2) has d_a coefficients
// (3) all coefficients are in [-(q_a-1)/2, (q_a-1)/2]
// Note: It does not check the normal of the coefficients, since if necessary, there will be more concrete checks on the normal.
// added and reviewed by Alice, 2024.06.24
// todo: review, by 2024.06
// reviewed by Ocean
func (pp *PublicParameter) PolyASanityCheck(a *PolyA) (bl bool) {
	if a == nil {
		return false
	}

	if len(a.coeffs) != pp.paramDA {
		return false
	}

	bound := (pp.paramQA - 1) / 2
	for i := 0; i < len(a.coeffs); i++ {
		if a.coeffs[i] < -bound || a.coeffs[i] > bound {
			return false
		}
	}

	return true
}

// PolyANTTSanityCheck checks whether the input PolyANTT is well-form:
// (1) not nil
// (2) has d_a coefficients
// (3) all coefficients are in [-(q_a-1)/2, (q_a-1)/2]
// added and reviewed by Alice, 2024.06.24
// todo: review, by 2024.06
// reviewed by Ocean
func (pp *PublicParameter) PolyANTTSanityCheck(a *PolyANTT) (bl bool) {
	if a == nil {
		return false
	}

	if len(a.coeffs) != pp.paramDA {
		return false
	}

	bound := (pp.paramQA - 1) / 2
	for i := 0; i < len(a.coeffs); i++ {
		if a.coeffs[i] < -bound || a.coeffs[i] > bound {
			return false
		}
	}

	return true
}

// PolyAEtaSanityCheck checks whether the input PolyA is well-form:
// (1) not nil
// (2) has d_a coefficients
// (3) all coefficients are in [-(\eta_a-\beta_a), (\eta_a-\beta_a)]
func (pp *PublicParameter) PolyAEtaSanityCheck(a *PolyA) (bl bool) {
	if a == nil {
		return false
	}

	if len(a.coeffs) != pp.paramDA {
		return false
	}

	bound := pp.paramEtaA - int64(pp.paramBetaA)
	for i := 0; i < len(a.coeffs); i++ {
		if a.coeffs[i] < -bound || a.coeffs[i] > bound {
			return false
		}
	}

	return true
}

// PolyAGammaSanityCheck checks whether the input PolyA is well-form:
// (1) not nil
// (2) has d_a coefficients
// (3) all coefficients are in [-2,2]
func (pp *PublicParameter) PolyAGammaSanityCheck(a *PolyA) (bl bool) {
	if a == nil {
		return false
	}

	if len(a.coeffs) != pp.paramDA {
		return false
	}

	bound := int64(2)
	for i := 0; i < len(a.coeffs); i++ {
		if a.coeffs[i] < -bound || a.coeffs[i] > bound {
			return false
		}
	}

	return true
}

// sanity check functions	end
