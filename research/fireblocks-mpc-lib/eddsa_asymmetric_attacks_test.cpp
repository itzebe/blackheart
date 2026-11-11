// Malformed-peer-input attack harness for the asymmetric (client/server) EdDSA
// signing path.
//
// The upstream suite ships purpose-built attack cases for BAM and FROST
// (bam_test.cpp, frost_test.cpp) and, after this change, for CMP-ECDSA
// (cmp_ecdsa_attacks_test.cpp), but the asymmetric EdDSA path -- in which a
// single client device co-signs with one or more server shares -- had no attack
// cases at all. SECURITY-MODEL.md sections 4.3/4.4 place "a malformed peer
// message must not crash an honest co-signer or leak memory" in scope, so this
// file drives the honest server's broadcast_si() with adversarially corrupted
// client partial signatures and asserts the server rejects each one with a
// cosigner_exception.
//
// A crash, a hang, or a silent acceptance is a finding; a clean exception is
// the expected rejection. Run under ASAN/LSAN to also cover section 4.4.

#include <tests/catch.hpp>

#include "cosigner/asymmetric_eddsa_cosigner_client.h"
#include "cosigner/asymmetric_eddsa_cosigner_server.h"
#include "cosigner/cosigner_exception.h"
#include "cosigner/cmp_key_persistency.h"
#include "cosigner/mpc_globals.h"
#include "cosigner/platform_service.h"
#include "test_common.h"

#include <uuid/uuid.h>
#include <cstring>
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

const uint64_t CLIENT = 12345678;
const uint64_t SERVER = 1;

class attack_platform : public platform_service
{
public:
    explicit attack_platform(uint64_t id) : _id(id) {}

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
        for (auto it = flags.begin(); it != flags.end(); ++it)
            *it = 0;
    }
    void fill_eddsa_signing_info_from_metadata(std::vector<eddsa_signature_data>& info, const std::string&) const override
    {
        for (auto& sig : info)
            sig.flags = 0;
    }
    void fill_bam_signing_info_from_metadata(std::vector<bam_signing_properties>&, const std::string&) const override {}
    void fill_frost_signing_info_from_metadata(std::vector<frost_signing_properties>&, const std::string&) const override {}
    bool is_client_id(uint64_t player_id) const override { return CLIENT == player_id; }
    void mark_key_setup_in_progress(const std::string&) const override {}
    void clear_key_setup_in_progress(const std::string&) const override {}
    void prepare_for_signing(const std::string&, const std::string) override {}

    const uint64_t _id;
};

class client_persistency : public asymmetric_eddsa_cosigner_client::preprocessing_persistency
{
    void create_preprocessed_data(const std::string& key_id, uint64_t size) override
    {
        std::lock_guard<std::mutex> lock(_mutex);
        if (_preprocessed_data.find(key_id) != _preprocessed_data.end())
            throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        _preprocessed_data.emplace(key_id, std::vector<std::array<uint8_t, sizeof(ed25519_scalar_t)>>(size));
    }
    void store_preprocessed_data(const std::string& key_id, uint64_t index, const ed25519_scalar_t& k) override
    {
        std::lock_guard<std::mutex> lock(_mutex);
        auto it = _preprocessed_data.find(key_id);
        if (it == _preprocessed_data.end())
            throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        if (index >= it->second.size())
            throw cosigner_exception(cosigner_exception::INVALID_PRESIGNING_INDEX);
        memcpy(&((it->second[index])[0]), k, sizeof(ed25519_scalar_t));
    }
    void load_preprocessed_data(const std::string& key_id, uint64_t index, ed25519_scalar_t& k) override
    {
        static uint8_t ZERO[sizeof(ed25519_scalar_t)] = {0};
        std::lock_guard<std::mutex> lock(_mutex);
        auto it = _preprocessed_data.find(key_id);
        if (it == _preprocessed_data.end())
            throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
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

class server_persistency : public asymmetric_eddsa_cosigner_server::signing_persistency
{
    void create_preprocessed_data(const std::string& key_id, uint64_t size) override
    {
        std::unique_lock<std::shared_mutex> lock(_mutex);
        if (_preprocessed_data.find(key_id) != _preprocessed_data.end())
            throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        _preprocessed_data.emplace(key_id, std::vector<eddsa_commitment>(size));
    }
    void store_preprocessed_data(const std::string& key_id, uint64_t index, const eddsa_commitment& R_commitment) override
    {
        std::unique_lock<std::shared_mutex> lock(_mutex);
        auto it = _preprocessed_data.find(key_id);
        if (it == _preprocessed_data.end())
            throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        if (index >= it->second.size())
            throw cosigner_exception(cosigner_exception::INVALID_PRESIGNING_INDEX);
        it->second[index] = R_commitment;
    }
    void load_preprocessed_data(const std::string& key_id, uint64_t index, eddsa_commitment& R_commitment) override
    {
        static uint8_t ZERO[sizeof(ed25519_scalar_t)] = {0};
        std::unique_lock<std::shared_mutex> lock(_mutex);
        auto it = _preprocessed_data.find(key_id);
        if (it == _preprocessed_data.end())
            throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        if (index >= it->second.size() || memcmp(it->second[index].data(), ZERO, sizeof(commitments_sha256_t)) == 0)
            throw cosigner_exception(cosigner_exception::INVALID_PRESIGNING_INDEX);
        R_commitment = it->second[index];
        memset(it->second[index].data(), 0, sizeof(commitments_sha256_t));
    }
    void delete_preprocessed_data(const std::string& key_id) override
    {
        std::unique_lock<std::shared_mutex> lock(_mutex);
        _preprocessed_data.erase(key_id);
    }
    void store_commitments(const std::string& txid, const std::map<uint64_t, std::vector<eddsa_commitment>>& commitments) override
    {
        std::unique_lock<std::shared_mutex> lock(_mutex);
        if (_commitments.find(txid) != _commitments.end())
            throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        _commitments[txid] = commitments;
    }
    void load_commitments(const std::string& txid, std::map<uint64_t, std::vector<eddsa_commitment>>& commitments) override
    {
        std::shared_lock<std::shared_mutex> lock(_mutex);
        auto it = _commitments.find(txid);
        if (it == _commitments.end())
            throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        commitments = it->second;
    }
    void delete_commitments(const std::string& txid) override
    {
        std::unique_lock<std::shared_mutex> lock(_mutex);
        _commitments.erase(txid);
    }
    void store_signing_data(const std::string& txid, const asymmetric_eddsa_signing_metadata& data, bool update) override
    {
        std::unique_lock<std::shared_mutex> lock(_mutex);
        if (!update && _signing_metadata.find(txid) != _signing_metadata.end())
            throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        _signing_metadata[txid] = data;
    }
    void load_signing_data(const std::string& txid, asymmetric_eddsa_signing_metadata& data) override
    {
        std::shared_lock<std::shared_mutex> lock(_mutex);
        auto it = _signing_metadata.find(txid);
        if (it == _signing_metadata.end())
            throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        data = it->second;
    }
    void delete_signing_data(const std::string& txid) override
    {
        std::unique_lock<std::shared_mutex> lock(_mutex);
        _signing_metadata.erase(txid);
    }

    mutable std::shared_mutex _mutex;
    std::map<std::string, std::map<uint64_t, std::vector<eddsa_commitment>>> _commitments;
    std::map<std::string, asymmetric_eddsa_signing_metadata> _signing_metadata;
    std::map<std::string, std::vector<eddsa_commitment>> _preprocessed_data;
};

struct client_info
{
    client_info(cmp_key_persistency& kp) : platform(CLIENT), service(platform, kp, persistency) {}
    attack_platform platform;
    client_persistency persistency;
    asymmetric_eddsa_cosigner_client service;
};

struct server_info
{
    server_info(cmp_key_persistency& kp) : platform(SERVER), service(platform, kp, persistency) {}
    attack_platform platform;
    server_persistency persistency;
    asymmetric_eddsa_cosigner_server service;
};

// The ed25519 group order L in little-endian byte order. A non-canonical s of
// s + L is equivalent modulo L, so a verifier that does not range-check s
// accepts a second, distinct signature encoding for the same message.
const uint8_t ED25519_ORDER_L[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2,
    0xde, 0xf9, 0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10};

// Runs one honest asymmetric-EdDSA 2/2 signing attempt, letting `corrupt`
// mutate the client's partial signatures just before the honest server
// verifies them. Returns true iff the server rejected the input cleanly.
bool server_rejects(cmp_key_persistency& client_key, cmp_key_persistency& server_key,
                    const std::string& keyid, const elliptic_curve256_point_t& pubkey,
                    const byte_vector_t& chaincode, const std::vector<uint32_t>& path,
                    const std::function<void(std::vector<eddsa_signature>&)>& corrupt)
{
    client_info client(client_key);
    server_info server(server_key);

    std::set<uint64_t> players_ids = {CLIENT, SERVER};
    std::set<std::string> players_str = {std::to_string(CLIENT), std::to_string(SERVER)};

    uuid_t uid;
    char request[37] = {0};
    uuid_generate_random(uid);
    uuid_unparse(uid, request);

    std::vector<eddsa_commitment> client_commitments;
    client.service.start_signature_preprocessing(TENANT_ID, keyid, request, 0, 1, 1, players_ids, client_commitments);
    server.service.store_presigning_data(keyid, request, 0, 1, 1, players_ids, CLIENT, client_commitments);

    uuid_t tuid;
    char txid[37] = {0};
    uuid_generate_random(tuid);
    uuid_unparse(tuid, txid);

    signing_data data;
    memcpy(data.chaincode, chaincode.data(), sizeof(HDChaincode));
    signing_block_data block;
    block.data.insert(block.data.begin(), 32, '0');
    block.path = path;
    data.blocks.push_back(block);

    std::vector<eddsa_commitment> server_commitments;
    std::vector<elliptic_curve_point> server_Rs;
    server.service.eddsa_sign_offline(keyid, txid, data, "", players_str, players_ids, 0, server_commitments, server_Rs);

    std::map<uint64_t, std::vector<elliptic_curve_point>> server_Rs_map;
    server_Rs_map[SERVER] = server_Rs;

    std::vector<eddsa_signature> partial_sigs;
    client.service.eddsa_sign_offline(keyid, txid, data, "", players_str, players_ids, 0, server_Rs_map, partial_sigs);

    if (corrupt)
        corrupt(partial_sigs);

    bool rejected = false;
    try
    {
        std::vector<eddsa_signature> sigs;
        std::set<uint64_t> send_to;
        bool final_signature = false;
        server.service.broadcast_si(txid, CLIENT, MPC_PROTOCOL_VERSION, partial_sigs, sigs, send_to, final_signature);
    }
    catch (const cosigner_exception&)
    {
        rejected = true;
    }
    return rejected;
}

} // namespace

TEST_CASE("eddsa_asymmetric_attacks")
{
    byte_vector_t chaincode(32, '\0');
    std::vector<uint32_t> path = {44, 0, 0, 0, 0};
    char keyid[37] = {0};
    elliptic_curve256_point_t pubkey;
    players_setup_info players;

    uuid_t uid;
    uuid_generate_random(uid);
    uuid_unparse(uid, keyid);
    players[CLIENT];
    players[SERVER];
    create_secret(players, EDDSA_ED25519, keyid, pubkey, MPC_PROTOCOL_VERSION);

    // Sanity: an uncorrupted run must complete without throwing.
    REQUIRE(server_rejects(players[CLIENT], players[SERVER], keyid, pubkey, chaincode, path, nullptr) == false);

    using corruption = std::pair<std::string, std::function<void(std::vector<eddsa_signature>&)>>;
    std::vector<corruption> corruptions = {
        {"empty partial sig vector", [](std::vector<eddsa_signature>& v) { v.clear(); }},
        {"extra partial sig element", [](std::vector<eddsa_signature>& v) { v.push_back(eddsa_signature()); }},
        {"R = point at infinity", [](std::vector<eddsa_signature>& v) { memset(v[0].R, 0, sizeof(ed25519_point_t)); }},
        {"R = 0xFF garbage", [](std::vector<eddsa_signature>& v) { memset(v[0].R, 0xFF, sizeof(ed25519_point_t)); }},
        {"R bit flip", [](std::vector<eddsa_signature>& v) { v[0].R[0] ^= 0x01; }},
        {"s = zero", [](std::vector<eddsa_signature>& v) { memset(v[0].s, 0, sizeof(ed25519_scalar_t)); }},
        {"s = 0xFF garbage", [](std::vector<eddsa_signature>& v) { memset(v[0].s, 0xFF, sizeof(ed25519_scalar_t)); }},
        {"s bit flip", [](std::vector<eddsa_signature>& v) { v[0].s[0] ^= 0x01; }},
        {"s = group order L (non-canonical)", [](std::vector<eddsa_signature>& v) { memcpy(v[0].s, ED25519_ORDER_L, sizeof(ED25519_ORDER_L)); }},
    };

    for (const auto& c : corruptions)
    {
        INFO("corruption: " << c.first);
        REQUIRE(server_rejects(players[CLIENT], players[SERVER], keyid, pubkey, chaincode, path, c.second));
    }
}
