use aztec::macros::aztec;

/// Private ZKPassport 18+ credential contract (Aztec v6.1.0).
///
/// Verifies a recursive BN254 UltraHonk zkPassport `outer_count_5` proof
/// (`age >= 18`, bound to `self.msg_sender()` and the network rollup version)
/// via the first-party `zkpassport_aztec_verifier` (`v0.2.0-beta.8`) against a
/// trusted `ZKPassportRegistry`, emits a per-passport uniqueness nullifier,
/// and issues a private `CredentialNote { policy_id }` to the caller using
/// unconstrained onchain self-delivery (no HandshakeRegistry handshake per
/// `aztec-v6` §8.10).
///
/// No disclosed attributes are ever passed to a public function.
/// `dev_mode` is unconditionally `false` (mock documents are always rejected).
#[aztec]
pub contract ZKPassportCredentials {
    use aztec::{
        macros::{functions::{external, initializer}, notes::note, storage::storage},
        messages::delivery::MessageDelivery,
        note::{note_interface::NoteProperties, note_viewer_options::NoteViewerOptions},
        protocol::{address::AztecAddress, traits::{Deserialize, Packable, Serialize}},
        state_vars::{Owned, PrivateSet, PublicImmutable},
        utils::comparison::Comparator,
    };
    use zkpassport_aztec_verifier::query::Query;
    use zkpassport_aztec_verifier::verify::{
        emit_uniqueness_nullifier, ServiceConfig, verify_zkpassport_proof_with_registry,
    };

    /// Minimum age required for the credential.
    pub global MIN_AGE: u8 = 18;

    /// Policy identifier stored inside issued `CredentialNote`s.
    pub global AGE_18_POLICY_ID: Field = 1;

    /// Default production service configuration for the demo app.
    /// Compiled at build time so hostname/ASCII validation runs statically.
    /// Production deployments pass `(DEMO_SERVICE.domain, DEMO_SERVICE.scope)`
    /// to `constructor`. Local-network verification against the upstream
    /// `zkpassport-packages` `v0.2.0-beta.8` `outer_count_5_age.json` fixture
    /// passes `(scope_hash("example.com"), 0)`.
    pub global DEMO_SERVICE: ServiceConfig =
        ServiceConfig::new("demo.aztec.network").scope("age-18-credential");

    /// Immutable service domain/scope configuration.
    /// `dev_mode` is never configurable and always remains `false`.
    #[derive(Eq, Packable)]
    pub struct ServiceDomainConfig {
        pub domain: Field,
        pub scope: Field,
    }

    /// Private credential note proving the owner satisfied `policy_id`.
    #[derive(Deserialize, Eq, Packable, Serialize)]
    #[note]
    pub struct CredentialNote {
        policy_id: Field,
    }

    #[storage]
    struct Storage<Context> {
        config: PublicImmutable<ServiceDomainConfig, Context>,
        credentials: Owned<PrivateSet<CredentialNote, Context>, Context>,
    }

    /// Initializes the immutable service domain and scope hashes.
    /// `domain` must be non-zero (enforced by `ServiceConfig::from_domain_hash`).
    /// `scope` may be `0` to match the entire domain.
    #[external("public")]
    #[initializer]
    fn constructor(domain: Field, scope: Field) {
        assert(domain != 0, "service domain required");
        self.storage.config.initialize(ServiceDomainConfig { domain, scope });
    }

    /// Claims a private 18+ credential for `self.msg_sender()`.
    ///
    /// Reads the `outer_count_5` proof capsule from slot 1 scoped to
    /// `capsule_scope`, verifies the recursive UltraHonk proof and registry
    /// roots/VK against `registry`, asserts `age >= 18` and binding to
    /// `self.msg_sender()` + network rollup version, emits the uniqueness
    /// nullifier (one claim per passport per contract), and delivers a private
    /// `CredentialNote` to the caller via `MessageDelivery::onchain_unconstrained()`.
    ///
    /// Delivery note (`aztec-v6` §8.10): Because the recipient is `self.msg_sender()`,
    /// an unconstrained self-send avoids triggering the recipient-revealing
    /// `HandshakeRegistry` handshake on Aztec v6.1.0 while keeping delivery onchain
    /// and recoverable from the user's seed.
    #[external("private")]
    fn claim_age_18(registry: AztecAddress, capsule_scope: AztecAddress) {
        let caller = self.msg_sender();
        let cfg = self.storage.config.read();

        let mut service = ServiceConfig::from_domain_hash(cfg.domain);
        service.scope = cfg.scope;
        // Explicitly non-dev-mode: mock documents are rejected.
        service.dev_mode = false;

        let query = Query::new().age_min(MIN_AGE).bind_user_address(caller);
        let verified = verify_zkpassport_proof_with_registry(
            self.context,
            registry,
            capsule_scope,
            service,
            query,
        );

        emit_uniqueness_nullifier(self.context, verified.unique_identifier);

        // Unconstrained self-send: no HandshakeRegistry handshake on v6.1.0 (§8.10).
        self.storage
            .credentials
            .at(caller)
            .insert(CredentialNote { policy_id: AGE_18_POLICY_ID })
            .deliver(MessageDelivery::onchain_unconstrained());
    }

    /// Returns whether `owner` holds an `AGE_18_POLICY_ID` credential note,
    /// as seen by the caller's PXE.
    #[external("utility")]
    unconstrained fn has_credential(owner: AztecAddress) -> bool {
        let options = NoteViewerOptions::new()
            .select(CredentialNote::properties().policy_id, Comparator.EQ, AGE_18_POLICY_ID)
            .set_limit(1);
        self.storage.credentials.at(owner).view_notes(options).len() == 1
    }

    /// Returns the configured `(domain, scope)` hashes.
    #[external("utility")]
    unconstrained fn get_service_config() -> (Field, Field) {
        let cfg = self.storage.config.read();
        (cfg.domain, cfg.scope)
    }
}
