// SPDX-License-Identifier: Apache-2.0

//! Contract upgrade mechanism (#502).
//!
//! Flow:
//!   1. Admin calls schedule_upgrade(new_wasm_hash) — pauses contract, sets timelock.
//!   2. After UPGRADE_TIMELOCK_SECS, admin calls execute_upgrade() — swaps WASM, unpauses.
//!   3. cancel_upgrade() aborts at any point before execution, unpauses.
//!   Rollback: call schedule_upgrade() with a previous known-good WASM hash.
//!   New proposal auto-cancels any pending unexecuted upgrade.

use soroban_sdk::{BytesN, Env};
use crate::storage::{get_admin, set_paused_cfg, UPGRADE_TIMELOCK_SECS};
use crate::types::{
    DataKey, ScheduledUpgrade,
    ERR_UPGRADE_TIMELOCK_NOT_MET, ERR_UPGRADE_NOT_SCHEDULED,
    ERR_UPGRADE_ALREADY_EXECUTED, ERR_UPGRADE_CANCELLED,
};
use crate::events;

fn save(env: &Env, u: &ScheduledUpgrade) {
    env.storage().instance().set(&DataKey::ScheduledUpgrade, u);
}

fn load(env: &Env) -> Option<ScheduledUpgrade> {
    env.storage().instance().get(&DataKey::ScheduledUpgrade)
}

/// Propose an upgrade. Pauses contract; auto-cancels any previous pending upgrade.
pub fn schedule_upgrade(env: &Env, new_wasm_hash: BytesN<32>) {
    let now = env.ledger().timestamp();
    if let Some(existing) = load(env) {
        if !existing.executed && !existing.cancelled {
            events::upgrade_cancelled(env, &existing.new_wasm_hash);
        }
    }
    let upgrade = ScheduledUpgrade {
        new_wasm_hash: new_wasm_hash.clone(),
        executable_after: now + UPGRADE_TIMELOCK_SECS,
        proposed_by: get_admin(env),
        executed: false,
        cancelled: false,
    };
    save(env, &upgrade);
    set_paused_cfg(env, true);
    events::global_paused(env, true);
    events::upgrade_scheduled(env, &new_wasm_hash, upgrade.executable_after);
}

/// Execute after timelock has elapsed. Swaps WASM and unpauses.
pub fn execute_upgrade(env: &Env) {
    let now = env.ledger().timestamp();
    let mut upgrade = load(env).expect(ERR_UPGRADE_NOT_SCHEDULED);
    assert!(!upgrade.cancelled, "{}", ERR_UPGRADE_CANCELLED);
    assert!(!upgrade.executed, "{}", ERR_UPGRADE_ALREADY_EXECUTED);
    assert!(now >= upgrade.executable_after, "{}", ERR_UPGRADE_TIMELOCK_NOT_MET);
    upgrade.executed = true;
    save(env, &upgrade);
    env.deployer().update_current_contract_wasm(upgrade.new_wasm_hash.clone());
    set_paused_cfg(env, false);
    events::global_paused(env, false);
    events::upgrade_executed(env, &upgrade.new_wasm_hash);
}

/// Cancel a pending upgrade before execution. Unpauses contract.
pub fn cancel_upgrade(env: &Env) {
    let mut upgrade = load(env).expect(ERR_UPGRADE_NOT_SCHEDULED);
    assert!(!upgrade.executed, "{}", ERR_UPGRADE_ALREADY_EXECUTED);
    assert!(!upgrade.cancelled, "{}", ERR_UPGRADE_CANCELLED);
    upgrade.cancelled = true;
    save(env, &upgrade);
    set_paused_cfg(env, false);
    events::global_paused(env, false);
    events::upgrade_cancelled(env, &upgrade.new_wasm_hash);
}

/// Read the scheduled upgrade state (for off-chain tooling / staged rollout checks).
pub fn get_scheduled_upgrade(env: &Env) -> Option<ScheduledUpgrade> {
    load(env)
}

#[cfg(test)]
mod tests {
    use super::*;
    use soroban_sdk::{testutils::Address as _, Address, BytesN, Env};
    use crate::{StreamContract, storage::set_admin};

    fn setup() -> (Env, Address) {
        let env = Env::default();
        env.mock_all_auths();
        let cid = env.register(StreamContract, ());
        let admin = Address::generate(&env);
        env.as_contract(&cid, || set_admin(&env, &admin));
        (env, cid)
    }

    fn h(env: &Env, b: u8) -> BytesN<32> { BytesN::from_array(env, &[b; 32]) }

    #[test]
    fn schedule_and_execute() {
        let (env, cid) = setup();
        env.as_contract(&cid, || {
            schedule_upgrade(&env, h(&env, 1));
            let s = get_scheduled_upgrade(&env).unwrap();
            env.ledger().set_timestamp(s.executable_after);
            execute_upgrade(&env);
            assert!(get_scheduled_upgrade(&env).unwrap().executed);
            assert!(!crate::storage::get_paused_cfg(&env));
        });
    }

    #[test]
    fn cancel_unpauses() {
        let (env, cid) = setup();
        env.as_contract(&cid, || {
            schedule_upgrade(&env, h(&env, 2));
            cancel_upgrade(&env);
            assert!(get_scheduled_upgrade(&env).unwrap().cancelled);
            assert!(!crate::storage::get_paused_cfg(&env));
        });
    }

    #[test]
    #[should_panic(expected = "E030")]
    fn execute_before_timelock_panics() {
        let (env, cid) = setup();
        env.as_contract(&cid, || {
            schedule_upgrade(&env, h(&env, 3));
            execute_upgrade(&env);
        });
    }

    #[test]
    fn new_proposal_replaces_old() {
        let (env, cid) = setup();
        env.as_contract(&cid, || {
            schedule_upgrade(&env, h(&env, 0xaa));
            schedule_upgrade(&env, h(&env, 0xbb));
            assert_eq!(get_scheduled_upgrade(&env).unwrap().new_wasm_hash, h(&env, 0xbb));
        });
    }
}
