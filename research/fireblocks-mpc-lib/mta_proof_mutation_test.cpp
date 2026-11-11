// Focused adversarial harness for the CMP-ECDSA MTA range-proof parser.
//
// Hypothesis: deserialize_mta_range_zkp (mta.cpp) trusts a peer-supplied length
// inconsistently with the internally calculated expected size, allowing an
// out-of-bounds read, an integer overflow, or acceptance of malformed data.
//
// This harness drives the honest party's mta_verify() with a malicious peer
// whose response.proof (the mta_range_zkp blob) is mutated in every way that
// could desynchronise the parser from its expected size:
//   * single-byte flips across the whole proof,
//   * the three internal size prefixes (ring-pedersen / paillier-priv / paillier-pub n),
//   * truncation by 1..N bytes and extension by 1..N bytes,
//   * zero, maximum and boundary values in the leading length fields,
//   * trailing bytes after a valid proof.
//
// Expected: every mutation is rejected with a cosigner_exception, never a crash
// and never a silent success. Run under ASAN/UBSAN in an NDEBUG build (the
// production configuration) -- a crash there is a real finding. Run the same
// binary built with assertions on (Debug) -- a failed assert there is only a
// debug-build observation, not a production vulnerability.
//
// SECURITY-MODEL.md 4.3/4.4 place "a malformed peer message must not crash an
// honest co-signer or leak memory" in scope.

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
#include <cstring>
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

class mta_platform : public platform_service
{
public:
    explicit mta_platform(uint64_t id) : _id(id) {}

private:
    void gen_random(size_t len, uint8_t* random_data) const override { RAND_bytes(random_data, len); }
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

class mta_signing_persistency : public cmp_ecdsa_online_signing_service::signing_persistency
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

struct mta_signer
{
    mta_signer(uint64_t id, const cmp_key_persistency& persistency)
        : platform(id), service(platform, persistency, signing_persistency) {}

    mta_platform platform;
    mta_signing_persistency signing_persistency;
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

std::map<uint64_t, std::vector<cmp_mta_request>> produce_requests(
    players_setup_info& players, const std::string& keyid, const std::string& txid,
    std::map<uint64_t, std::unique_ptr<mta_signer>>& services)
{
    std::set<uint64_t> players_ids;
    std::set<std::string> players_str;
    for (auto it = players.begin(); it != players.end(); ++it)
    {
        services.emplace(it->first, std::make_unique<mta_signer>(it->first, it->second));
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

std::map<uint64_t, cmp_mta_responses> produce_responses(
    players_setup_info& players, const std::string& keyid, const std::string& txid,
    std::map<uint64_t, std::unique_ptr<mta_signer>>& services)
{
    auto requests = produce_requests(players, keyid, txid, services);
    std::map<uint64_t, cmp_mta_responses> responses;
    for (auto it = services.begin(); it != services.end(); ++it)
        it->second->service.mta_response(txid, requests, MPC_PROTOCOL_VERSION, responses[it->first]);
    return responses;
}

// Applies `mutate` to the peer's proof on both MTA legs, then asserts the honest
// party either rejects cleanly or (for no-op mutations) still succeeds -- never
// crashes and never silently accepts a corrupted proof.
bool honest_rejects(std::map<uint64_t, cmp_mta_responses> responses,
                    std::map<uint64_t, std::unique_ptr<mta_signer>>& services,
                    const std::string& txid)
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

using proof_mutation = std::function<void(byte_vector_t&)>;

// Runs one proof mutation against a fresh run; returns true if rejected.
bool run_mutation(players_setup_info& players, const std::string& keyid,
                  const proof_mutation& mutate)
{
    std::map<uint64_t, std::unique_ptr<mta_signer>> services;
    const std::string txid = new_txid();
    auto responses = produce_responses(players, keyid, txid, services);
    auto& r = responses.at(PEER_ID).response[0];
    mutate(r.k_gamma_mta[HONEST_ID].proof);
    mutate(r.k_x_mta[HONEST_ID].proof);
    return honest_rejects(std::move(responses), services, txid);
}

} // namespace

TEST_CASE("mta_range_zkp_proof_mutation")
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

    // Sanity + capture a valid proof for reference.
    byte_vector_t valid_proof;
    {
        std::map<uint64_t, std::unique_ptr<mta_signer>> services;
        const std::string txid = new_txid();
        auto responses = produce_responses(players, keyid, txid, services);
        valid_proof = responses.at(PEER_ID).response[0].k_gamma_mta[HONEST_ID].proof;
        REQUIRE(valid_proof.size() > 16);
        std::vector<cmp_mta_deltas> deltas;
        REQUIRE_NOTHROW(services.at(HONEST_ID)->service.mta_verify(txid, responses, deltas));
    }

    SECTION("single-byte flip across the proof")
    {
        // ~2865 bytes: flip all of the first 16 (the length header and the head
        // of A) then every 64th byte, so the whole layout is covered while the
        // number of protocol runs stays bounded.
        for (size_t i = 0; i < valid_proof.size(); i += (i < 16 ? 1 : 64))
        {
            for (uint8_t mask : {(uint8_t)0x01, (uint8_t)0x80, (uint8_t)0xFF})
            {
                REQUIRE(run_mutation(players, keyid, [&](byte_vector_t& p) { p[i] ^= mask; }));
            }
        }
    }

    SECTION("internal size prefixes: ring-pedersen, paillier-priv, paillier-pub")
    {
        // The first 12 bytes are three uint32 length prefixes. Zero, 1, max and
        // an off-by-one on each must be rejected without a crash.
        const uint32_t values[] = {0u, 1u, 2u, 0xFFFFFFFFu, 0x7FFFFFFFu, 0x80000000u};
        for (size_t field = 0; field < 3; ++field)
        {
            for (uint32_t v : values)
            {
                REQUIRE(run_mutation(players, keyid, [&](byte_vector_t& p) {
                    memcpy(p.data() + field * sizeof(uint32_t), &v, sizeof(uint32_t));
                }));
            }
            // off-by-one around the genuine value
            REQUIRE(run_mutation(players, keyid, [&](byte_vector_t& p) {
                uint32_t cur; memcpy(&cur, p.data() + field * sizeof(uint32_t), sizeof(uint32_t));
                uint32_t dec = cur - 1, inc = cur + 1;
                memcpy(p.data() + field * sizeof(uint32_t), &dec, sizeof(uint32_t));
            }));
            REQUIRE(run_mutation(players, keyid, [&](byte_vector_t& p) {
                uint32_t cur; memcpy(&cur, p.data() + field * sizeof(uint32_t), sizeof(uint32_t));
                uint32_t inc = cur + 1;
                memcpy(p.data() + field * sizeof(uint32_t), &inc, sizeof(uint32_t));
            }));
        }
    }

    SECTION("truncation, sampled every 64 bytes plus every length below 16")
    {
        // The proof is ~2865 bytes; a full 0..N sweep is ~2865 protocol runs.
        // Sample every 64th length and always include the first 16.
        for (size_t len = 0; len < valid_proof.size(); len += (len < 16 ? 1 : 64))
        {
            REQUIRE(run_mutation(players, keyid, [&](byte_vector_t& p) { p.resize(len); }));
        }
    }

    SECTION("extension by 1..16 trailing bytes")
    {
        for (size_t extra = 1; extra <= 16; ++extra)
        {
            REQUIRE(run_mutation(players, keyid, [&](byte_vector_t& p) { p.resize(p.size() + extra, 0xAB); }));
        }
    }

    SECTION("zeroed and 0xFF proof bodies")
    {
        REQUIRE(run_mutation(players, keyid, [&](byte_vector_t& p) { std::fill(p.begin(), p.end(), 0x00); }));
        REQUIRE(run_mutation(players, keyid, [&](byte_vector_t& p) { std::fill(p.begin(), p.end(), 0xFF); }));
        // keep the size prefixes intact so the parse proceeds past the header
        REQUIRE(run_mutation(players, keyid, [&](byte_vector_t& p) {
            std::fill(p.begin() + 12, p.end(), 0x00);
        }));
    }

    SECTION("randomised multi-byte corruption corpus")
    {
        uint32_t state = 0xB1AC0DEu;
        auto xs = [&]() { state ^= state << 13; state ^= state >> 17; state ^= state << 5; return state; };
        for (int iter = 0; iter < 200; ++iter)
        {
            const size_t n = 1 + (xs() % 16);
            std::vector<std::pair<size_t, uint8_t>> edits;
            for (size_t m = 0; m < n; ++m)
                edits.emplace_back(xs() % valid_proof.size(), (uint8_t)xs());
            REQUIRE(run_mutation(players, keyid, [&](byte_vector_t& p) {
                for (auto& e : edits) p[e.first] ^= e.second;
            }));
        }
    }
}
