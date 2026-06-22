//! Sumcheck wrappers used by Pacmem.

use binius_core::{fiat_shamir::Challenger, protocols::sumcheck};
pub use binius_core::{
	protocols::sumcheck::{
		BatchSumcheckOutput, CompositeSumClaim, Error, RoundCoeffs, RoundProof, SumcheckClaim,
		batch_prove, batch_verify, immediate_switchover_heuristic,
		prove::{
			RegularSumcheckProver, SumcheckProver,
			front_loaded::BatchProver as FrontLoadedBatchProver,
		},
		standard_switchover_heuristic,
	},
	transcript::{ProverTranscript, VerifierTranscript},
};
use binius_field::{Field, TowerField};
use binius_math::{CompositionPoly, EvaluationOrder};

/// Builds a single-composition sumcheck claim.
pub fn claim<F, Composition>(
	n_vars: usize,
	n_multilinears: usize,
	composition: Composition,
	sum: F,
) -> Result<SumcheckClaim<F, Composition>, sumcheck::Error>
where
	F: Field,
	Composition: CompositionPoly<F>,
{
	SumcheckClaim::new(n_vars, n_multilinears, vec![CompositeSumClaim { composition, sum }])
}

/// Builds one composite-sum claim.
pub const fn composite_sum<F: Field, Composition>(
	composition: Composition,
	sum: F,
) -> CompositeSumClaim<F, Composition> {
	CompositeSumClaim { composition, sum }
}

/// Proves one sumcheck instance using Binius' sumcheck prover.
pub fn prove<F, Prover, Challenger_>(
	prover: Prover,
	transcript: &mut ProverTranscript<Challenger_>,
) -> Result<BatchSumcheckOutput<F>, sumcheck::Error>
where
	F: TowerField,
	Prover: SumcheckProver<F>,
	Challenger_: Challenger,
{
	sumcheck::batch_prove(vec![prover], transcript)
}

/// Proves a batch of sumcheck instances using Binius' batching.
pub fn prove_batch<F, Prover, Challenger_>(
	provers: Vec<Prover>,
	transcript: &mut ProverTranscript<Challenger_>,
) -> Result<BatchSumcheckOutput<F>, sumcheck::Error>
where
	F: TowerField,
	Prover: SumcheckProver<F>,
	Challenger_: Challenger,
{
	sumcheck::batch_prove(provers, transcript)
}

/// Verifies one sumcheck instance using Binius' sumcheck verifier.
pub fn verify<F, Composition, Challenger_>(
	evaluation_order: EvaluationOrder,
	claim: &SumcheckClaim<F, Composition>,
	transcript: &mut VerifierTranscript<Challenger_>,
) -> Result<BatchSumcheckOutput<F>, sumcheck::Error>
where
	F: TowerField,
	Composition: CompositionPoly<F>,
	Challenger_: Challenger,
{
	sumcheck::batch_verify(evaluation_order, std::slice::from_ref(claim), transcript)
}

/// Verifies a batch of sumcheck instances using Binius' batching.
pub fn verify_batch<F, Composition, Challenger_>(
	evaluation_order: EvaluationOrder,
	claims: &[SumcheckClaim<F, Composition>],
	transcript: &mut VerifierTranscript<Challenger_>,
) -> Result<BatchSumcheckOutput<F>, sumcheck::Error>
where
	F: TowerField,
	Composition: CompositionPoly<F>,
	Challenger_: Challenger,
{
	sumcheck::batch_verify(evaluation_order, claims, transcript)
}
