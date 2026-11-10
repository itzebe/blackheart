// Malformed-peer-input attack harness for the CMP-ECDSA online signing path.
//
// The upstream suite ships purpose-built attack cases for BAM and FROST
// (bam_test.cpp, frost_test.cpp) but none for CMP-ECDSA or asymmetric EdDSA.
// SECURITY-MODEL.md sections 4.3/4.4 place "a malformed peer message must not
// crash an honest co-signer or leak memory" in scope, so this file drives the
// honest party's mta_verify() with adversarially corrupted peer responses and
// asserts the honest party rejects each one with a cosigner_exception.
//
// A crash, a hang, or a silent success is a finding; a clean exception is the
// expected rejection. Run under ASAN/LSAN to also cover section 4.4.

#include <tests/catch.hpp>

#include "cosigner/cmp_ecdsa_online_signing_service.h"
#include "cosigner/cmp_ecdsa_signing_service.h"
#include "cosigner/cosigner_exception.h"
#include "cosigner/mpc_globals.h"
#include "cosigner/platform_service.h"
#include "crypto/elliptic_curve_algebra/elliptic_curve256_algebra.h"
#include "test_common.h"

#include <uuid/uuid.h>
#include <openssl/rand.h>

#include <chrono>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <shared_mutex>
#include <string>
#include <vector>

using namespace fireblocks::common::cosigner;

using Clock = std::conditional<std::chrono::high_resolution_clock::is_steady,
                               std::chrono::high_resolution_clock,
                               std::chrono::steady_clock>::type;

namespace
{

constexpr uint64_t HONEST_ID = 1;
constexpr uint64_t PEER_ID = 2;

class attack_platform : public platform_service
{
public:
    explicit attack_platform(uint64_t id) : _id(id) {}

private:
    void gen_random(size_t len, uint8_t* random_data) const override
    {
        RAND_bytes(random_data, len);
    }

    uint64_t now_msec() const override
    {
        return std::chrono::time_point_cast<std::chrono::milliseconds>(Clock::now()).time_since_epoch().count();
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
        for (auto it = flags.begin(); it != flags.end(); ++it)
            *it = 0;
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

class attack_signing_persistency : public cmp_ecdsa_online_signing_service::signing_persistency
{
    void store_cmp_signing_data(const std::string& txid, const cmp_signing_metadata& data) override
    {
        std::unique_lock lock(_mutex);
        if (_metadata.find(txid) != _metadata.end())
            throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        _metadata[txid] = data;
    }
    void load_cmp_signing_data(const std::string& txid, cmp_signing_metadata& data) const override
    {
        std::shared_lock lock(_mutex);
        auto it = _metadata.find(txid);
        if (it == _metadata.end())
            throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        data = it->second;
    }
    void update_cmp_signing_data(const std::string& txid, const cmp_signing_metadata& data) override
    {
        std::unique_lock lock(_mutex);
        auto it = _metadata.find(txid);
        if (it == _metadata.end())
            throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        it->second = data;
    }
    void delete_temporary_signing_data(const std::string& txid) override
    {
        std::unique_lock lock(_mutex);
        _metadata.erase(txid);
    }

    mutable std::shared_mutex _mutex;
    std::map<std::string, cmp_signing_metadata> _metadata;
};

struct attack_signer
{
    attack_signer(uint64_t id, const cmp_key_persistency& persistency)
        : platform(id), service(platform, persistency, signing_persistency) {}

    attack_platform platform;
    attack_signing_persistency signing_persistency;
    cmp_ecdsa_online_signing_service service;
};

std::string new_txid()
{
    uuid_t uid;
    char txid[37] = {0};
    uuid_generate_random(uid);
    uuid_unparse(uid, txid);
    return std::string(txid);
}

// Drives start_signing for every player and returns each party's request
// vector, ready to be corrupted before the honest party's mta_response.
std::map<uint64_t, std::vector<cmp_mta_request>> produce_requests(
    players_setup_info& players,
    const std::string& keyid,
    const std::string& txid,
    std::map<uint64_t, std::unique_ptr<attack_signer>>& services)
{
    std::set<uint64_t> players_ids;
    std::set<std::string> players_str;
    for (auto it = players.begin(); it != players.end(); ++it)
    {
        services.emplace(it->first, std::make_unique<attack_signer>(it->first, it->second));
        players_ids.insert(it->first);
        players_str.insert(std::to_string(it->first));
    }

    signing_data data;
    HDChaincode chaincode = {0};
    memcpy(data.chaincode, chaincode, sizeof(HDChaincode));
    signing_block_data block;
    block.data.insert(block.data.begin(), 32, '0');
    block.path = {44, 0, 0, 0, 0};
    data.blocks.push_back(block);

    std::map<uint64_t, std::vector<cmp_mta_request>> requests;
    for (auto it = services.begin(); it != services.end(); ++it)
        it->second->service.start_signing(keyid, txid, ECDSA_SECP256K1, data, "", players_str, players_ids, requests[it->first]);

    return requests;
}

// Drives start_signing -> mta_response for every player and returns the full
// response map, ready for the honest party's mta_verify.
std::map<uint64_t, cmp_mta_responses> produce_responses(
    players_setup_info& players,
    const std::string& keyid,
    const std::string& txid,
    std::map<uint64_t, std::unique_ptr<attack_signer>>& services)
{
    auto requests = produce_requests(players, keyid, txid, services);

    std::map<uint64_t, cmp_mta_responses> responses;
    for (auto it = services.begin(); it != services.end(); ++it)
        it->second->service.mta_response(txid, requests, MPC_PROTOCOL_VERSION, responses[it->first]);

    return responses;
}

// True when the honest party rejects the corrupted peer responses cleanly.
bool honest_rejects(const std::string& keyid, const std::string& txid,
                    std::map<uint64_t, cmp_mta_responses> responses,
                    std::map<uint64_t, std::unique_ptr<attack_signer>>& services)
{
    std::vector<cmp_mta_deltas> deltas;
    try
    {
        services.at(HONEST_ID)->service.mta_verify(txid, responses, deltas);
    }
    catch (const cosigner_exception&)
    {
        return true;
    }
    return false;
}

} // namespace

TEST_CASE("cmp_ecdsa_attacks")
{
    static players_setup_info players;
    static char keyid[37] = {0};
    static elliptic_curve256_point_t pubkey;

    uuid_t uid;
    uuid_generate_random(uid);
    uuid_unparse(uid, keyid);
    players[HONEST_ID];
    players[PEER_ID];
    create_secret(players, ECDSA_SECP256K1, keyid, pubkey, MPC_PROTOCOL_VERSION);

    // Sanity: an uncorrupted run must complete without throwing.
    {
        std::map<uint64_t, std::unique_ptr<attack_signer>> services;
        const std::string txid = new_txid();
        auto responses = produce_responses(players, keyid, txid, services);
        REQUIRE(responses.at(PEER_ID).response.size() == 1);
        std::vector<cmp_mta_deltas> deltas;
        REQUIRE_NOTHROW(services.at(HONEST_ID)->service.mta_verify(txid, responses, deltas));
    }

    // Each corruption mutates only the malicious peer's response vector.
    using corruption = std::pair<std::string, std::function<void(cmp_mta_responses&)>>;
    std::vector<corruption> corruptions = {
        {"empty response vector", [](cmp_mta_responses& r) { r.response.clear(); }},
        {"extra response element", [](cmp_mta_responses& r) { r.response.push_back(cmp_mta_response()); }},
        {"missing gamma mta entry", [](cmp_mta_responses& r) { r.response[0].k_gamma_mta.erase(HONEST_ID); }},
        {"empty gamma mta message", [](cmp_mta_responses& r) { r.response[0].k_gamma_mta[HONEST_ID].message.clear(); }},
        {"truncated gamma mta message", [](cmp_mta_responses& r) { r.response[0].k_gamma_mta[HONEST_ID].message.resize(1); }},
        {"oversized gamma mta message", [](cmp_mta_responses& r) { r.response[0].k_gamma_mta[HONEST_ID].message.resize(4096, 0xAB); }},
        {"empty gamma mta proof", [](cmp_mta_responses& r) { r.response[0].k_gamma_mta[HONEST_ID].proof.clear(); }},
        {"truncated gamma mta proof", [](cmp_mta_responses& r) { r.response[0].k_gamma_mta[HONEST_ID].proof.resize(3); }},
        {"empty gamma commitment", [](cmp_mta_responses& r) { r.response[0].k_gamma_mta[HONEST_ID].commitment.clear(); }},
        {"missing gamma proof", [](cmp_mta_responses& r) { r.response[0].gamma_proofs.erase(HONEST_ID); }},
        {"empty gamma proof", [](cmp_mta_responses& r) { r.response[0].gamma_proofs[HONEST_ID].clear(); }},
        {"GAMMA = point at infinity", [](cmp_mta_responses& r) { memset(r.response[0].GAMMA.data, 0, sizeof(elliptic_curve256_point_t)); }},
        {"GAMMA = 0xFF garbage", [](cmp_mta_responses& r) { memset(r.response[0].GAMMA.data, 0xFF, sizeof(elliptic_curve256_point_t)); }},
        {"missing k_x mta entry", [](cmp_mta_responses& r) { r.response[0].k_x_mta.erase(HONEST_ID); }},
        {"empty k_x mta message", [](cmp_mta_responses& r) { r.response[0].k_x_mta[HONEST_ID].message.clear(); }},
        {"oversized k_x mta message", [](cmp_mta_responses& r) { r.response[0].k_x_mta[HONEST_ID].message.resize(4096, 0xCD); }},
        {"wrong ack", [](cmp_mta_responses& r) { r.ack[0] ^= 0xFF; }},
    };

    for (const auto& c : corruptions)
    {
        std::map<uint64_t, std::unique_ptr<attack_signer>> services;
        const std::string txid = new_txid();
        auto responses = produce_responses(players, keyid, txid, services);
        c.second(responses.at(PEER_ID));
        INFO("corruption: " << c.first);
        REQUIRE(honest_rejects(keyid, txid, std::move(responses), services));
    }

    // Peer -> honest direction: the malicious peer corrupts its own mta
    // REQUEST vector before the honest party calls mta_response. Some fields
    // (e.g. the gamma commitment) are validated downstream when the honest
    // party later verifies the peer's response, so a corruption must be
    // rejected either at mta_response or at the honest party's mta_verify --
    // but never accepted silently and never crash.
    using request_corruption = std::pair<std::string, std::function<void(std::vector<cmp_mta_request>&)>>;
    std::vector<request_corruption> request_corruptions = {
        {"empty request vector", [](std::vector<cmp_mta_request>& v) { v.clear(); }},
        {"extra request element", [](std::vector<cmp_mta_request>& v) { v.push_back(cmp_mta_request()); }},
        {"empty mta message", [](std::vector<cmp_mta_request>& v) { v[0].mta.message.clear(); }},
        {"oversized mta message", [](std::vector<cmp_mta_request>& v) { v[0].mta.message.resize(8192, 0xAB); }},
        {"missing k proof", [](std::vector<cmp_mta_request>& v) { v[0].mta_proofs.erase(HONEST_ID); }},
        {"empty k proof", [](std::vector<cmp_mta_request>& v) { v[0].mta_proofs[HONEST_ID].clear(); }},
        {"empty commitment", [](std::vector<cmp_mta_request>& v) { v[0].mta.commitment.clear(); }},
        {"A = infinity", [](std::vector<cmp_mta_request>& v) { memset(v[0].A.data, 0, sizeof(elliptic_curve256_point_t)); }},
        {"B = garbage", [](std::vector<cmp_mta_request>& v) { memset(v[0].B.data, 0xFF, sizeof(elliptic_curve256_point_t)); }},
        {"Z = infinity", [](std::vector<cmp_mta_request>& v) { memset(v[0].Z.data, 0, sizeof(elliptic_curve256_point_t)); }},
    };

    for (const auto& c : request_corruptions)
    {
        std::map<uint64_t, std::unique_ptr<attack_signer>> services;
        const std::string txid = new_txid();
        auto requests = produce_requests(players, keyid, txid, services);
        c.second(requests.at(PEER_ID));
        INFO("request corruption: " << c.first);

        bool rejected = false;
        std::map<uint64_t, cmp_mta_responses> responses;
        try
        {
            for (auto it = services.begin(); it != services.end(); ++it)
                it->second->service.mta_response(txid, requests, MPC_PROTOCOL_VERSION, responses[it->first]);
            std::vector<cmp_mta_deltas> deltas;
            services.at(HONEST_ID)->service.mta_verify(txid, responses, deltas);
        }
        catch (const cosigner_exception&)
        {
            rejected = true;
        }
        REQUIRE(rejected);
    }
}
