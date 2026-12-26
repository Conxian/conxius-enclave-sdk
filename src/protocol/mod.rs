//! Protocol primitives for the Conxian universal-chain capability surface.
//!
//! This module groups Bitcoin, Lightning, Babylon BTC staking, settlement
//! bridges/rails, x402 machine-to-machine payments, chain abstraction, and the
//! digital license terms in [`licensing`].

pub mod a2p;
pub mod account_abstraction;
pub mod ark;
pub mod asset;
pub mod asset_tests;
pub mod babylon;
pub mod bip322;
pub mod bitcoin;
pub mod bitcoin_tests;
pub mod bitvm;
pub mod bitvm2;
pub mod bridges;
pub mod business;
pub mod cctp;
pub mod chain_abstraction;
pub mod control_model_adapter;
pub mod covenant;
pub mod credit;
pub mod dlc;
pub mod economy;
pub mod economy_tests;
pub mod ethereum;
pub mod fiat;
pub mod frost;
#[cfg(feature = "frost-crypto")]
pub mod frost_crypto;
pub mod groth16_bn254;
pub mod identity;
pub mod intent;
pub mod job_card;
/// Digital license terms and zero-manual-onboarding verification.
pub mod licensing;
pub mod lightning;
pub mod lightning_channel;
pub mod mandate;
pub mod mmr;
pub mod musig2;
pub mod nexus;
pub mod opportunity;
pub mod qsb;
pub mod rgb;
pub mod settlement;
pub mod settlement_service;
pub mod sidl;
pub mod solana;
pub mod solver;
pub mod stablecoin_orchestrator;
pub mod stacks;
pub mod statechain;
pub mod swap_router;
pub mod universal_tests;
pub mod zkml;
