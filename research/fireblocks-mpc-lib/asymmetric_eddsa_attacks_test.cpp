// Adversarial test harnesses for the *asymmetric EdDSA* (2-party / n-party,
// additive) signing path of fireblocks/mpc-lib.
//
// Motivation: the upstream suite ships purpose-built attack cases for BAM
// (bam_ecdsa_attacks), FROST (frost_attacks) and CMP (cmp_ecdsa_attacks) but
// none for the asymmetric EdDSA path. SECURITY-MODEL.md §4.3/§4.4 place
// "a malformed peer message must not crash an honest co-signer" in scope, so
// these harnesses drive an honest *server* with adversarially corrupted client
// messages and assert that every corruption is cleanly rejected.
//
// The threat model (§1.1) is: the CLIENT (a mobile device) is malicious; the
// SERVER is honest and must preserve §1.2 guarantees (key secrecy, threshold,
// liveness) and must not crash or leak.

#include <iostream>
#include <chrono>
#include <shared_mutex>
#include <tests/catch.hpp>

#include "cosigner/asymmetric_eddsa_cosigner_client.h"
#include "cosigner/asymmetric_eddsa_cosigner_server.h"
#include "cosigner/cosigner_exception.h"
#include "test_common.h"
#include "crypto/elliptic_curve_algebra/elliptic_curve256_algebra.h"
#include "cosigner/cmp_key_persistency.h"
#include "cosigner/mpc_globals.h"

#include <string.h>

#include <openssl/rand.h>

static const uint64_t CLIENT_ID = 12345678;
using namespace fireblocks::common::cosigner;

using Clock = std::conditional<std::chrono::high_resolution_clock::is_steady, std::chrono::high_resolution_clock,
        std::chrono::steady_clock>::type;

class asym_attack_platform : public platform_service
{
public:
    asym_attack_platform(uint64_t id) : _id(id), _use_keccak(false) {}
    void set_use_keccak(bool use_keccak) {_use_keccak = use_keccak;}
private:
    void gen_random(size_t len, uint8_t* random_data) const override { RAND_bytes(random_data, len); }
    uint64_t now_msec() const override { return std::chrono::time_point_cast<std::chrono::milliseconds>(Clock::now()).time_since_epoch().count(); }
    const std::string get_current_tenantid() const override {return TENANT_ID;}
    uint64_t get_id_from_keyid(const std::string& key_id) const override {return _id;}
    void derive_initial_share(const share_derivation_args& derive_from, cosigner_sign_algorithm algorithm, elliptic_curve256_scalar_t* key) const override { assert(0);}
    byte_vector_t encrypt_for_player(const uint64_t id, const byte_vector_t& data, const std::optional<std::string>& verify_modulus = std::nullopt) const override {return data;}
    byte_vector_t decrypt_message(const byte_vector_t& encrypted_data) const override {return encrypted_data;}
    bool backup_key(const std::string& key_id, cosigner_sign_algorithm algorithm, const elliptic_curve256_scalar_t& private_key, const cmp_key_metadata& metadata, const auxiliary_keys& aux) override {return true;}
    void on_start_signing(const std::string& key_id, const std::string& txid, const signing_data& data, const std::string& metadata_json, const std::set<std::string>& players, const signing_type signature_type) override {}
    void fill_signing_info_from_metadata(const std::string& metadata, std::vector<uint32_t>& flags) const override
    { for (auto i = flags.begin(); i != flags.end(); ++i) *i = _use_keccak ? EDDSA_KECCAK : 0; }
    void fill_eddsa_signing_info_from_metadata(std::vector<eddsa_signature_data>& info, const std::string& metadata) const override
    { for (auto i = info.begin(); i != info.end(); ++i) i->flags = _use_keccak ? EDDSA_KECCAK : 0; }
    void fill_bam_signing_info_from_metadata(std::vector<bam_signing_properties>& info, const std::string& metadata) const override {}
    void fill_frost_signing_info_from_metadata(std::vector<frost_signing_properties>& info, const std::string& metadata) const override {}
    bool is_client_id(uint64_t player_id) const override {return CLIENT_ID == player_id;}
    void mark_key_setup_in_progress(const std::string& key_id) const override {}
    void clear_key_setup_in_progress(const std::string& key_id) const override {}
    void prepare_for_signing(const std::string& key_id, const std::string tx_id) override {}

    const uint64_t _id;
    bool _use_keccak;
};

class attack_client_persistency : public asymmetric_eddsa_cosigner_client::preprocessing_persistency
{
    void create_preprocessed_data(const std::string& key_id, uint64_t size) override
    {
        std::lock_guard<std::mutex> lock(_mutex);
        if (_preprocessed_data.find(key_id) != _preprocessed_data.end())
            throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        _preprocessed_data.emplace(key_id, std::move(std::vector<std::array<uint8_t, sizeof(ed25519_scalar_t)>>(size)));
    }
    void store_preprocessed_data(const std::string& key_id, uint64_t index, const ed25519_scalar_t& k) override
    {
        std::lock_guard<std::mutex> lock(_mutex);
        auto it = _preprocessed_data.find(key_id);
        if (it == _preprocessed_data.end()) throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        if (index >= it->second.size()) throw cosigner_exception(cosigner_exception::INVALID_PRESIGNING_INDEX);
        memcpy(&((it->second[index])[0]), k, sizeof(ed25519_scalar_t));
    }
    void load_preprocessed_data(const std::string& key_id, uint64_t index, ed25519_scalar_t& k) override
    {
        static uint8_t ZERO[sizeof(ed25519_scalar_t)] = {0};
        std::lock_guard<std::mutex> lock(_mutex);
        auto it = _preprocessed_data.find(key_id);
        if (it == _preprocessed_data.end()) throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        if (index >= it->second.size() || memcmp(&((it->second[index])[0]), ZERO, sizeof(ed25519_scalar_t)) == 0)
            throw cosigner_exception(cosigner_exception::INVALID_PRESIGNING_INDEX);
        memcpy(k, &((it->second[index])[0]), sizeof(ed25519_scalar_t));
        memset(&((it->second[index])[0]), 0, sizeof(ed25519_scalar_t));
    }
    void delete_preprocessed_data(const std::string& key_id) override
    {
        std::lock_guard<std::mutex> lock(_mutex);
        _preprocessed_data.erase(key_id);
    }
    mutable std::mutex _mutex;
    std::map<std::string, std::vector<std::array<uint8_t, sizeof(ed25519_scalar_t)>>> _preprocessed_data;
};

class attack_server_persistency : public asymmetric_eddsa_cosigner_server::signing_persistency
{
    void create_preprocessed_data(const std::string& key_id, uint64_t size) override
    {
        std::unique_lock lock(_mutex);
        if (_preprocessed_data.find(key_id) != _preprocessed_data.end())
            throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        _preprocessed_data.emplace(key_id, std::move(std::vector<eddsa_commitment>(size)));
    }
    void store_preprocessed_data(const std::string& key_id, uint64_t index, const eddsa_commitment& R_commitment) override
    {
        std::unique_lock lock(_mutex);
        auto it = _preprocessed_data.find(key_id);
        if (it == _preprocessed_data.end()) throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        if (index >= it->second.size()) throw cosigner_exception(cosigner_exception::INVALID_PRESIGNING_INDEX);
        it->second[index] = R_commitment;
    }
    void load_preprocessed_data(const std::string& key_id, uint64_t index, eddsa_commitment& R_commitment) override
    {
        static uint8_t ZERO[sizeof(ed25519_scalar_t)] = {0};
        std::unique_lock lock(_mutex);
        auto it = _preprocessed_data.find(key_id);
        if (it == _preprocessed_data.end()) throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        if (index >= it->second.size() || memcmp(it->second[index].data(), ZERO, sizeof(commitments_sha256_t)) == 0)
            throw cosigner_exception(cosigner_exception::INVALID_PRESIGNING_INDEX);
        R_commitment = it->second[index];
        memset(it->second[index].data(), 0, sizeof(commitments_sha256_t));
    }
    void delete_preprocessed_data(const std::string& key_id) override
    {
        std::unique_lock lock(_mutex);
        _preprocessed_data.erase(key_id);
    }
    void store_commitments(const std::string& txid, const std::map<uint64_t, std::vector<eddsa_commitment>>& commitments) override
    {
        std::unique_lock lock(_mutex);
        if (_commitments.find(txid) != _commitments.end())
            throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        _commitments[txid] = commitments;
    }
    void load_commitments(const std::string& txid, std::map<uint64_t, std::vector<eddsa_commitment>>& commitments) override
    {
        std::shared_lock lock(_mutex);
        auto it = _commitments.find(txid);
        if (it == _commitments.end()) throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        commitments = it->second;
    }
    void delete_commitments(const std::string& txid) override
    {
        std::unique_lock lock(_mutex);
        _commitments.erase(txid);
    }
    void store_signing_data(const std::string& txid, const asymmetric_eddsa_signing_metadata& data, bool update) override
    {
        std::unique_lock lock(_mutex);
        if (!update && _signing_metadata.find(txid) != _signing_metadata.end())
            throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        _signing_metadata[txid] = data;
    }
    void load_signing_data(const std::string& txid, asymmetric_eddsa_signing_metadata& data) override
    {
        std::shared_lock lock(_mutex);
        auto it = _signing_metadata.find(txid);
        if (it == _signing_metadata.end()) throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        data = it->second;
    }
    void delete_signing_data(const std::string& txid) override
    {
        std::unique_lock lock(_mutex);
        _signing_metadata.erase(txid);
    }
    mutable std::shared_mutex _mutex;
    std::map<std::string, std::map<uint64_t, std::vector<eddsa_commitment>>> _commitments;
    std::map<std::string, asymmetric_eddsa_signing_metadata> _signing_metadata;
    std::map<std::string, std::vector<eddsa_commitment>> _preprocessed_data;
};

struct attack_client_info
{
    attack_client_info(uint64_t player_id, cmp_key_persistency& key_persistency) : id(player_id), platform_service(player_id), service(platform_service, key_persistency, persistency) {}
    uint64_t id;
    asym_attack_platform platform_service;
    attack_client_persistency persistency;
    asymmetric_eddsa_cosigner_client service;
};

struct attack_server_info
{
    attack_server_info(uint64_t id, cmp_key_persistency& key_persistency) : platform_service(id), service(platform_service, key_persistency, persistency) {}
    asym_attack_platform platform_service;
    attack_server_persistency persistency;
    asymmetric_eddsa_cosigner_server service;
};

// Build a 2/2 key and presigning data, then run the honest server up to the
// point where it consumes the client's partial signatures (broadcast_si).
static void setup_2of2(players_setup_info& players, elliptic_curve256_point_t& pubkey, std::string& keyid)
{
    uuid_t uid;
    uuid_generate_random(uid);
    char kid[37] = {0};
    uuid_unparse(uid, kid);
    keyid = kid;
    players[CLIENT_ID];
    players[1];
    create_secret(players, EDDSA_ED25519, keyid, pubkey, fireblocks::common::cosigner::MPC_PROTOCOL_VERSION);
}

// Minimal presigning: client commits to R values, server stores the commitments.
static const uint64_t SERVER_ID = 1;

static void preprocess_2of2(attack_server_info& server, attack_client_info& client, const std::string& keyid)
{
    uuid_t uid;
    char request[37] = {0};
    uuid_generate_random(uid);
    uuid_unparse(uid, request);

    std::set<uint64_t> players_ids = {client.id, SERVER_ID};
    (void)server;

    std::vector<std::array<uint8_t, sizeof(commitments_sha256_t)>> R_commitments;
    REQUIRE_NOTHROW(client.service.start_signature_preprocessing(TENANT_ID, keyid, request, 0, 4, 4, players_ids, R_commitments));
    REQUIRE_NOTHROW(server.service.store_presigning_data(keyid, request, 0, 4, 4, players_ids, client.id, R_commitments));
}

TEST_CASE("asymmetric_eddsa_attacks")
{
    byte_vector_t chaincode(32, '\0');
    std::vector<uint32_t> path = {44, 0, 0, 0, 0};
    elliptic_curve256_point_t pubkey;
    players_setup_info players;
    std::string keyid;
    setup_2of2(players, pubkey, keyid);

    std::map<uint64_t, std::unique_ptr<attack_server_info>> servers;
    servers.emplace(1, std::make_unique<attack_server_info>(1, players[1]));
    attack_client_info client(CLIENT_ID, players[CLIENT_ID]);

    preprocess_2of2(*servers[1], client, keyid);

    // Honest server starts the signing round: it generates its own R and, for
    // n == 2, immediately returns Rs (no commitment exchange).
    signing_data data;
    memcpy(data.chaincode, chaincode.data(), sizeof(HDChaincode));
    signing_block_data block;
    block.data.insert(block.data.begin(), 32, '0');
    block.path = path;
    data.blocks.push_back(block);

    std::set<uint64_t> players_ids = {CLIENT_ID, 1};
    std::set<std::string> players_str = {std::to_string(CLIENT_ID), "1"};

    std::vector<eddsa_commitment> R_commitments;
    std::vector<elliptic_curve_point> server_Rs;
    REQUIRE_NOTHROW(servers[1]->service.eddsa_sign_offline(keyid, std::string("tx1"), data, "", players_str, players_ids, 0, R_commitments, server_Rs));
    REQUIRE(server_Rs.size() == 1);

    // Honest client computes its own partial signature (baseline, valid).
    std::vector<eddsa_signature> honest_partial;
    REQUIRE_NOTHROW(client.service.eddsa_sign_offline(keyid, std::string("tx1"), data, "", players_str, players_ids, 0, {{1, server_Rs}}, honest_partial));
    REQUIRE(honest_partial.size() == 1);

    SECTION("corrupted R (not matching client's stored commitment) is rejected")
    {
        std::vector<eddsa_signature> corrupted = honest_partial;
        corrupted[0].R[0] ^= 0xFF; // flip a byte in R
        std::vector<eddsa_signature> sigs;
        std::set<uint64_t> send_to;
        bool final_sig = false;
        REQUIRE_THROWS_AS(servers[1]->service.broadcast_si(std::string("tx1"), CLIENT_ID, MPC_PROTOCOL_VERSION, corrupted, sigs, send_to, final_sig), cosigner_exception);
    }

    SECTION("forged s (algebraically invalid partial signature) is rejected")
    {
        std::vector<eddsa_signature> corrupted = honest_partial;
        corrupted[0].s[0] ^= 0x01; // tamper with the scalar
        std::vector<eddsa_signature> sigs;
        std::set<uint64_t> send_to;
        bool final_sig = false;
        REQUIRE_THROWS_AS(servers[1]->service.broadcast_si(std::string("tx1"), CLIENT_ID, MPC_PROTOCOL_VERSION, corrupted, sigs, send_to, final_sig), cosigner_exception);
    }

    SECTION("wrong partial-signature count is rejected")
    {
        std::vector<eddsa_signature> corrupted = honest_partial;
        corrupted.push_back(honest_partial[0]);
        std::vector<eddsa_signature> sigs;
        std::set<uint64_t> send_to;
        bool final_sig = false;
        REQUIRE_THROWS_AS(servers[1]->service.broadcast_si(std::string("tx1"), CLIENT_ID, MPC_PROTOCOL_VERSION, corrupted, sigs, send_to, final_sig), cosigner_exception);
    }

    SECTION("non-client sender id is rejected")
    {
        std::vector<eddsa_signature> sigs;
        std::set<uint64_t> send_to;
        bool final_sig = false;
        REQUIRE_THROWS_AS(servers[1]->service.broadcast_si(std::string("tx1"), 1 /*a server id, not a client*/, MPC_PROTOCOL_VERSION, honest_partial, sigs, send_to, final_sig), cosigner_exception);
    }

    SECTION("sender not part of the signers list is rejected")
    {
        std::vector<eddsa_signature> sigs;
        std::set<uint64_t> send_to;
        bool final_sig = false;
        REQUIRE_THROWS_AS(servers[1]->service.broadcast_si(std::string("tx1"), 999999 /*unknown*/, MPC_PROTOCOL_VERSION, honest_partial, sigs, send_to, final_sig), cosigner_exception);
    }
}
