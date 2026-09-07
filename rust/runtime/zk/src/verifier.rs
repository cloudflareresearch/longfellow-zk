// Copyright 2026 Google LLC.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use core::fmt;

use runtime_algebra::{ElementOf, InterpolatorFactory, ZkField};
use runtime_ligero::param::{LigeroConfig, LigeroParam};
use runtime_random::Transcript;
use runtime_sumcheck::TranscriptSumcheck;

use crate::{common::ZkContext, ZkProof};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZkVerificationError {
    SumcheckProofLayerMismatch {
        expected: usize,
        actual: usize,
    },
    SumcheckProofRoundMismatch {
        layer: usize,
        expected: usize,
        actual: usize,
    },
    PublicInputLengthMismatch {
        expected: usize,
        actual: usize,
    },
    LigeroVerification(String),
}

impl fmt::Display for ZkVerificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SumcheckProofLayerMismatch { expected, actual } => {
                write!(
                    f,
                    "Sumcheck proof layer count mismatch: expected {}, got {}",
                    expected, actual
                )
            }
            Self::SumcheckProofRoundMismatch {
                layer,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "Sumcheck proof round count mismatch in layer {}: expected {}, got {}",
                    layer, expected, actual
                )
            }
            Self::PublicInputLengthMismatch { expected, actual } => {
                write!(
                    f,
                    "Public input length mismatch: expected {}, got {}",
                    expected, actual
                )
            }
            Self::LigeroVerification(err) => write!(f, "Ligero commitment proof error: {}", err),
        }
    }
}

impl std::error::Error for ZkVerificationError {}

/// The Zero-Knowledge Verifier.
pub struct ZkVerifier<const W: usize, F: ZkField<W>> {
    pub circuit: core_proto::circuit::Circuit<F>,
    pub config: LigeroConfig,
}

impl<const W: usize, F: ZkField<W>> ZkVerifier<W, F> {
    /// Constructs a new `ZkVerifier` with the given Ligero configuration.
    pub fn new(circuit: core_proto::circuit::Circuit<F>, config: LigeroConfig) -> Self {
        Self { circuit, config }
    }

    pub fn geometry<IF: InterpolatorFactory<W, F>>(
        &self,
        ctx: &ZkContext<'_, W, F, IF>,
    ) -> runtime_proto::ZkProofGeometry {
        assert!(
            self.circuit.raw.ninput >= self.circuit.raw.npublic_input,
            "npublic_input ({}) exceeds ninput ({})",
            self.circuit.raw.npublic_input,
            self.circuit.raw.ninput
        );

        let n_witness = self.circuit.raw.ninput - self.circuit.raw.npublic_input;
        let pad_sz = crate::circuit_pad::CircuitPad::pad_size::<W, F>(&self.circuit);
        let ligero_param = LigeroParam::new(
            n_witness + pad_sz,
            self.circuit.raw.layers.len(),
            self.config,
            ctx.make_interpolator,
        );
        let sc_geom = runtime_proto::sumcheck::SumcheckProofGeometry {
            logw_layers: self
                .circuit
                .raw
                .layers
                .iter()
                .map(core_proto::Layer::logw)
                .collect(),
        };
        runtime_proto::ZkProofGeometry {
            sc_geom,
            com_geom: ligero_param.geom,
        }
    }

    /// Replays commitment transmission from P to V.
    pub fn recv_commitment<IF: InterpolatorFactory<W, F>>(
        &self,
        zkp: &ZkProof<W, F>,
        tv: &mut Transcript,
        ctx: &ZkContext<'_, W, F, IF>,
    ) {
        assert!(
            self.circuit.raw.ninput >= self.circuit.raw.npublic_input,
            "npublic_input ({}) exceeds ninput ({})",
            self.circuit.raw.npublic_input,
            self.circuit.raw.ninput
        );

        let n_witness = self.circuit.raw.ninput - self.circuit.raw.npublic_input;
        let pad_sz = crate::circuit_pad::CircuitPad::pad_size::<W, F>(&self.circuit);
        let ligero_param = LigeroParam::new(
            n_witness + pad_sz,
            self.circuit.raw.layers.len(),
            self.config,
            ctx.make_interpolator,
        );
        let mut lv = runtime_ligero::LigeroVerifier::new(tv, &ligero_param);
        let _phase = util::phase_guard!("zk.recv_commitment");
        lv.receive_commitment(&zkp.com);
    }

    /// Verifies ZK proof against public inputs and circuit.
    pub fn verify<IF: InterpolatorFactory<W, F>>(
        &self,
        pub_inputs: Vec<ElementOf<F>>,
        zkp: &ZkProof<W, F>,
        tv: &mut Transcript,
        ctx: &ZkContext<'_, W, F, IF>,
    ) -> Result<(), ZkVerificationError> {
        assert!(
            self.circuit.raw.ninput >= self.circuit.raw.npublic_input,
            "npublic_input ({}) exceeds ninput ({})",
            self.circuit.raw.npublic_input,
            self.circuit.raw.ninput
        );

        if pub_inputs.len() != self.circuit.raw.npublic_input {
            return Err(ZkVerificationError::PublicInputLengthMismatch {
                expected: self.circuit.raw.npublic_input,
                actual: pub_inputs.len(),
            });
        }
        if zkp.sumcheck_proof.layers.len() != self.circuit.raw.layers.len() {
            return Err(ZkVerificationError::SumcheckProofLayerMismatch {
                expected: self.circuit.raw.layers.len(),
                actual: zkp.sumcheck_proof.layers.len(),
            });
        }
        for (ly, (plr, clr)) in zkp
            .sumcheck_proof
            .layers
            .iter()
            .zip(&self.circuit.raw.layers)
            .enumerate()
        {
            if plr.hp[0].len() != clr.logw() || plr.hp[1].len() != clr.logw() {
                return Err(ZkVerificationError::SumcheckProofRoundMismatch {
                    layer: ly,
                    expected: clr.logw(),
                    actual: plr.hp[0].len(),
                });
            }
        }

        // Initialize Fiat-Shamir transcript with the sumcheck statement here, rather than
        // relying on sumcheck_verifier (since ZkVerifier calls symbolic_sumcheck_verifier_core
        // directly instead of standard sumcheck verification).
        {
            let _phase = util::phase_guard!("zk.sumcheck_fiat_shamir");
            tv.write_sumcheck_statement(&self.circuit, &pub_inputs, ctx.f);
        }

        let n_witness = self.circuit.raw.ninput - self.circuit.raw.npublic_input;
        let (a, b) = {
            let _phase = util::phase_guard!("zk.verifier_constraints");
            crate::symbolic_sumcheck_verifier::symbolic_sumcheck_verifier_core(
                n_witness,
                &pub_inputs,
                &self.circuit,
                &zkp.sumcheck_proof,
                None,
                tv,
                ctx.f,
            )
        };

        let statement_hash = crate::common::DEFAULT_STATEMENT_HASH;

        let pad_sz = crate::circuit_pad::CircuitPad::pad_size::<W, F>(&self.circuit);
        let ligero_param = LigeroParam::new(
            n_witness + pad_sz,
            self.circuit.raw.layers.len(),
            self.config,
            ctx.make_interpolator,
        );
        let lqc = crate::common::setup_lqc(n_witness, &self.circuit);

        let mut lv = runtime_ligero::LigeroVerifier::new(tv, &ligero_param);
        lv.verify(
            &b,
            &zkp.com,
            &zkp.com_proof,
            &a,
            &statement_hash,
            &lqc,
            ctx.make_interpolator,
            ctx.f,
        )
        .map_err(|e| ZkVerificationError::LigeroVerification(format!("{e:?}")))
    }
}

/// Retains per-circuit Ligero setup across proof verifications.
pub struct PreparedZkVerifier<'a, const W: usize, F: ZkField<W>, IF: InterpolatorFactory<W, F>> {
    verifier: &'a ZkVerifier<W, F>,
    ctx: &'a ZkContext<'a, W, F, IF>,
    ligero_param: LigeroParam,
    lqc: Vec<runtime_ligero::param::LigeroQuadraticConstraint>,
    prepared: runtime_ligero::param::PreparedInterpolators<IF::Interpolator>,
}

impl<'a, const W: usize, F: ZkField<W>, IF: InterpolatorFactory<W, F>>
    PreparedZkVerifier<'a, W, F, IF>
{
    /// Precomputes Ligero setup for `verifier` under `ctx`, so it is done once for however many
    /// proofs are subsequently checked with [`Self::verify`].
    pub fn new(verifier: &'a ZkVerifier<W, F>, ctx: &'a ZkContext<'a, W, F, IF>) -> Self {
        assert!(
            verifier.circuit.raw.ninput >= verifier.circuit.raw.npublic_input,
            "npublic_input ({}) exceeds ninput ({})",
            verifier.circuit.raw.npublic_input,
            verifier.circuit.raw.ninput
        );

        let n_witness = verifier.circuit.raw.ninput - verifier.circuit.raw.npublic_input;
        let pad_sz = crate::circuit_pad::CircuitPad::pad_size::<W, F>(&verifier.circuit);
        let ligero_param = LigeroParam::new(
            n_witness + pad_sz,
            verifier.circuit.raw.layers.len(),
            verifier.config,
            ctx.make_interpolator,
        );
        let lqc = crate::common::setup_lqc(n_witness, &verifier.circuit);
        let prepared =
            runtime_ligero::param::PreparedInterpolators::new(&ligero_param, ctx.make_interpolator);
        for layer in &verifier.circuit.raw.layers {
            let _ = layer.checkpoints();
        }

        Self {
            verifier,
            ctx,
            ligero_param,
            lqc,
            prepared,
        }
    }

    /// Same geometry as [`ZkVerifier::geometry`], read from the precomputed `LigeroParam`.
    pub fn geometry(&self) -> runtime_proto::ZkProofGeometry {
        let sc_geom = runtime_proto::sumcheck::SumcheckProofGeometry {
            logw_layers: self
                .verifier
                .circuit
                .raw
                .layers
                .iter()
                .map(core_proto::Layer::logw)
                .collect(),
        };
        runtime_proto::ZkProofGeometry {
            sc_geom,
            com_geom: self.ligero_param.geom,
        }
    }

    /// Replays commitment transmission from P to V.
    pub fn recv_commitment(&self, zkp: &ZkProof<W, F>, tv: &mut Transcript) {
        let mut lv = runtime_ligero::LigeroVerifier::new(tv, &self.ligero_param);
        let _phase = util::phase_guard!("zk.recv_commitment");
        lv.receive_commitment(&zkp.com);
    }

    /// Verifies a ZK proof against public inputs and circuit, reusing the interpolators built
    /// in [`Self::new`] rather than calling the factory again.
    ///
    /// Requires `Sync`/`Send` because [`runtime_ligero::LigeroVerifier::verify_prepared`] may
    /// run the Ligero dot-product check across multiple threads.
    pub fn verify(
        &self,
        pub_inputs: Vec<ElementOf<F>>,
        zkp: &ZkProof<W, F>,
        tv: &mut Transcript,
    ) -> Result<(), ZkVerificationError>
    where
        F: Sync,
        ElementOf<F>: Send + Sync,
        IF::Interpolator: Sync,
    {
        let circuit = &self.verifier.circuit;

        if pub_inputs.len() != circuit.raw.npublic_input {
            return Err(ZkVerificationError::PublicInputLengthMismatch {
                expected: circuit.raw.npublic_input,
                actual: pub_inputs.len(),
            });
        }
        if zkp.sumcheck_proof.layers.len() != circuit.raw.layers.len() {
            return Err(ZkVerificationError::SumcheckProofLayerMismatch {
                expected: circuit.raw.layers.len(),
                actual: zkp.sumcheck_proof.layers.len(),
            });
        }
        for (ly, (plr, clr)) in zkp
            .sumcheck_proof
            .layers
            .iter()
            .zip(&circuit.raw.layers)
            .enumerate()
        {
            if plr.hp[0].len() != clr.logw() || plr.hp[1].len() != clr.logw() {
                return Err(ZkVerificationError::SumcheckProofRoundMismatch {
                    layer: ly,
                    expected: clr.logw(),
                    actual: plr.hp[0].len(),
                });
            }
        }

        // See the note in `ZkVerifier::verify` on why the sumcheck statement is written here
        // rather than left to sumcheck_verifier.
        {
            let _phase = util::phase_guard!("zk.sumcheck_fiat_shamir");
            tv.write_sumcheck_statement(circuit, &pub_inputs, self.ctx.f);
        }

        let n_witness = circuit.raw.ninput - circuit.raw.npublic_input;
        let (a, b) = {
            let _phase = util::phase_guard!("zk.verifier_constraints");
            crate::symbolic_sumcheck_verifier::symbolic_sumcheck_verifier_core_parallel(
                n_witness,
                &pub_inputs,
                circuit,
                &zkp.sumcheck_proof,
                None,
                tv,
                self.ctx.f,
            )
        };

        let statement_hash = crate::common::DEFAULT_STATEMENT_HASH;

        let mut lv = runtime_ligero::LigeroVerifier::new(tv, &self.ligero_param);
        lv.verify_prepared(
            &b,
            &zkp.com,
            &zkp.com_proof,
            &a,
            &statement_hash,
            &self.lqc,
            &self.prepared,
            self.ctx.f,
        )
        .map_err(|e| ZkVerificationError::LigeroVerification(format!("{e:?}")))
    }
}
