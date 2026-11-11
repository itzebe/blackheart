// MPC-001 reachability probe: does a crafted CMP setup message deliver a
// malformed peer auxiliary key to the three length-prefix deserializers?
//
// MPC-001 is the observation that paillier_public_key_deserialize
// (paillier.c:417), ring_pedersen_public_deserialize (ring_pedersen.c:372) and
// paillier_commitment_public_key_deserialize (paillier_commitment.c:539) end
// with assert(bytes_consumed == buffer_len). A malicious peer controls the
// 4-byte length prefix in its serialized key, so a key declared one byte short
// aborts an assert-enabled co-signer.
//
// This harness closes the reachability gap: it runs the real CMP setup protocol
// (generate_setup_commitments -> store_setup_commitments -> generate_setup_proofs)
// against an honest party, replacing the malicious peer's committed
// paillier_public_key with a well-formed-but-one-short key. Because the setup
// commitment is a plain SHA-256 commitment (commitments.c), the malicious party
// can commit to whatever key bytes it later sends, so the honest party's
// commitment check passes and the malformed key reaches deserialize_auxiliary_keys.
//
// Expected on a production (NDEBUG) build: the honest party rejects the key with
// a cosigner_exception (size < minimum), no crash. On an assert-enabled (Debug)
// build: the same input aborts on the length assertion -- a debug-build-only
// observation, not a production vulnerability.

#include <tests/catch.hpp>

#include "cosigner/cmp_setup_service.h"
#include "cosigner/cosigner_exception.h"
#include "cosigner/mpc_globals.h"
#include "cosigner/platform_service.h"
#include "crypto/commitments/commitments.h"
#include "crypto/paillier/paillier.h"
#include "crypto/elliptic_curve_algebra/elliptic_curve256_algebra.h"
#include "test_common.h"

#include <uuid/uuid.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include <chrono>
#include <cstring>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

using namespace fireblocks::common::cosigner;

namespace
{

constexpr uint64_t HONEST_ID = 1;
constexpr uint64_t PEER_ID = 2;

class setup_platform : public platform_service
{
public:
    explicit setup_platform(uint64_t id) : _id(id) {}

private:
    void gen_random(size_t len, uint8_t* random_data) const override { RAND_bytes(random_data, len); }
    uint64_t now_msec() const override
    {
        return std::chrono::time_point_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()).time_since_epoch().count();
    }
    const std::string get_current_tenantid() const override { return TENANT_ID; }
    uint64_t get_id_from_keyid(const std::string&) const override { return _id; }
    void derive_initial_share(const share_derivation_args&, cosigner_sign_algorithm, elliptic_curve256_scalar_t*) const override { assert(0); }
    byte_vector_t encrypt_for_player(const uint64_t, const byte_vector_t& data, const std::optional<std::string>& = std::nullopt) const override { return data; }
    byte_vector_t decrypt_message(const byte_vector_t& encrypted_data) const override { return encrypted_data; }
    bool backup_key(const std::string&, cosigner_sign_algorithm, const elliptic_curve256_scalar_t&, const cmp_key_metadata&, const auxiliary_keys&) override { return true; }
    void on_start_signing(const std::string&, const std::string&, const signing_data&, const std::string&, const std::set<std::string>&, const signing_type) override {}
    void fill_signing_info_from_metadata(const std::string&, std::vector<uint32_t>& flags) const override
    {
        for (auto it = flags.begin(); it != flags.end(); ++it) *it = 0;
    }
    void fill_eddsa_signing_info_from_metadata(std::vector<eddsa_signature_data>&, const std::string&) const override {}
    void fill_bam_signing_info_from_metadata(std::vector<bam_signing_properties>&, const std::string&) const override {}
    void fill_frost_signing_info_from_metadata(std::vector<frost_signing_properties>&, const std::string&) const override {}
    bool is_client_id(uint64_t) const override { return false; }
    void mark_key_setup_in_progress(const std::string&) const override {}
    void clear_key_setup_in_progress(const std::string&) const override {}
    void prepare_for_signing(const std::string&, const std::string) override {}

    const uint64_t _id;
};

struct setup_signer
{
    setup_signer(uint64_t id, setup_persistency& persistency)
        : platform(id), service(platform, persistency) {}

    setup_platform platform;
    cmp_setup_service service;
};

std::string new_keyid()
{
    uuid_t uid;
    char keyid[37] = {0};
    uuid_generate_random(uid);
    uuid_unparse(uid, keyid);
    return std::string(keyid);
}

// Drives the real CMP setup to the decommitment step for both parties. The
// returned decommitments are what each party would broadcast; the caller may
// tamper with the malicious peer's entry before the honest party consumes it.
struct setup_round
{
    std::map<uint64_t, commitment> commitments;
    std::map<uint64_t, setup_decommitment> decommitments;
};

setup_round drive_setup_to_decommitment(const std::string& keyid,
                                        std::map<uint64_t, std::unique_ptr<setup_signer>>& services,
                                        std::map<uint64_t, setup_persistency>& persistencies)
{
    std::vector<uint64_t> players_ids = {HONEST_ID, PEER_ID};
    for (uint64_t id : players_ids)
    {
        persistencies[id];
        services.emplace(id, std::make_unique<setup_signer>(id, persistencies.at(id)));
    }

    setup_round round;
    for (auto it = services.begin(); it != services.end(); ++it)
        it->second->service.generate_setup_commitments(keyid, TENANT_ID, ECDSA_SECP256K1, players_ids, players_ids.size(), 0, {}, round.commitments[it->first]);

    // The malicious peer reveals its decommitment first so the harness knows the
    // real key bytes; a real peer computes this locally.
    services.at(PEER_ID)->service.store_setup_commitments(keyid, round.commitments, MPC_PROTOCOL_VERSION, round.decommitments[PEER_ID]);
    return round;
}

// Simulates the peer delivering a key: recompute the peer's round-1 commitment
// over the key bytes, recompute the peer's ack over the resulting commitment
// map (a malicious peer that saw the honest commitment can do both), and have
// the honest party store that map and produce its own decommitment. With the
// untampered key this reproduces the honest protocol exactly (the negative
// control); with a tampered key it delivers the malformed key to the honest
// party's deserializer.
void deliver_peer_key(const std::string& keyid,
                      setup_round& round,
                      std::map<uint64_t, std::unique_ptr<setup_signer>>& services,
                      const byte_vector_t& key)
{
    auto& peer = round.decommitments.at(PEER_ID);
    peer.paillier_public_key = key;

    commitment commit;
    commitments_ctx_t* ctx = nullptr;
    REQUIRE(commitments_ctx_commitment_new(&ctx) == COMMITMENTS_SUCCESS);
    REQUIRE(commitments_ctx_commitment_update(ctx, keyid.data(), (uint32_t)keyid.size()) == COMMITMENTS_SUCCESS);
    REQUIRE(commitments_ctx_commitment_update(ctx, &PEER_ID, sizeof(uint64_t)) == COMMITMENTS_SUCCESS);
    REQUIRE(commitments_ctx_commitment_update(ctx, peer.seed, sizeof(commitments_sha256_t)) == COMMITMENTS_SUCCESS);
    REQUIRE(commitments_ctx_commitment_update(ctx, peer.share.X.data, sizeof(elliptic_curve256_point_t)) == COMMITMENTS_SUCCESS);
    REQUIRE(commitments_ctx_commitment_update(ctx, peer.share.schnorr_R.data, sizeof(elliptic_curve256_point_t)) == COMMITMENTS_SUCCESS);
    REQUIRE(commitments_ctx_commitment_update(ctx, peer.paillier_public_key.data(), (uint32_t)peer.paillier_public_key.size()) == COMMITMENTS_SUCCESS);
    REQUIRE(commitments_ctx_commitment_update(ctx, peer.ring_pedersen_public_key.data(), (uint32_t)peer.ring_pedersen_public_key.size()) == COMMITMENTS_SUCCESS);
    REQUIRE(commitments_ctx_commitment_final(ctx, &commit.data) == COMMITMENTS_SUCCESS);

    round.commitments[PEER_ID] = commit;

    // Mirrors ack_message() in cmp_setup_service.cpp.
    {
        SHA256_CTX ack_ctx;
        SHA256_Init(&ack_ctx);
        for (auto it = round.commitments.begin(); it != round.commitments.end(); ++it)
        {
            SHA256_Update(&ack_ctx, &it->first, sizeof(uint64_t));
            SHA256_Update(&ack_ctx, &it->second.data, sizeof(commitments_commitment_t));
        }
        SHA256_Final(peer.ack, &ack_ctx);
    }

    // The honest party stores the commitment map (including the peer's entry) and
    // produces its own decommitment. Only the honest party's own commitment is
    // checked here, so the peer entry is accepted as delivered.
    services.at(HONEST_ID)->service.store_setup_commitments(keyid, round.commitments, MPC_PROTOCOL_VERSION, round.decommitments[HONEST_ID]);
}

} // namespace

TEST_CASE("mpc001_setup_reachability")
{
    // Fresh, per-section state: a static persistency map with a shared keyid
    // would leak state across Catch2's per-section re-execution of the case.
    std::map<uint64_t, setup_persistency> persistencies;
    const std::string keyid = new_keyid();

    std::map<uint64_t, std::unique_ptr<setup_signer>> services;
    auto round = drive_setup_to_decommitment(keyid, services, persistencies);
    REQUIRE(round.decommitments.at(PEER_ID).paillier_public_key.size() > 8);

    // Drives the honest party's setup_proofs step and returns true if it rejected
    // with a cosigner_exception. Reaching this point without a crash/abort is the
    // SECURITY-MODEL 4.3 invariant; rejection vs. silent acceptance is reported.
    auto drive_honest_setup = [&]() -> bool {
        setup_zk_proofs proofs;
        try
        {
            services.at(HONEST_ID)->service.generate_setup_proofs(keyid, round.decommitments, proofs);
        }
        catch (const cosigner_exception&)
        {
            return true;
        }
        return false;
    };

    SECTION("negative control: an untampered peer key completes setup")
    {
        deliver_peer_key(keyid, round, services, round.decommitments.at(PEER_ID).paillier_public_key);
        bool rejected = drive_honest_setup();
        INFO("untampered peer key rejected=" << rejected);
        CHECK_FALSE(rejected);
    }

    SECTION("truncate the peer Paillier key's declared length by one byte")
    {
        // Decrement the 4-byte length prefix inside the serialized key, leaving
        // the buffer the same length -- the MPC-001 trigger (a).
        byte_vector_t key = round.decommitments.at(PEER_ID).paillier_public_key;
        uint32_t n_len;
        memcpy(&n_len, key.data(), sizeof(uint32_t));
        n_len -= 1;
        memcpy(key.data(), &n_len, sizeof(uint32_t));
        deliver_peer_key(keyid, round, services, key);

        bool rejected = drive_honest_setup();
        INFO("length-prefix-1 rejected=" << rejected);
        // In NDEBUG the parsed key is one byte short, so the minimum-size check
        // rejects it; on an assert-enabled build the deserializer aborts first.
        CHECK(rejected);
    }

    SECTION("append a trailing byte to the peer Paillier key")
    {
        // MPC-001 trigger (b). This harness targets the production (NDEBUG)
        // library: the trailing byte is silently ignored and the (otherwise
        // valid) key is accepted -- no crash, no security consequence. On an
        // assert-enabled library the deserializer aborts instead; that case is
        // demonstrated by poc/malformed_length_prefix_poc.c, not here.
        byte_vector_t key = round.decommitments.at(PEER_ID).paillier_public_key;
        key.push_back(0x00);
        deliver_peer_key(keyid, round, services, key);

        bool rejected = drive_honest_setup();
        INFO("trailing-byte rejected=" << rejected);
        CHECK_FALSE(rejected);
    }
}
