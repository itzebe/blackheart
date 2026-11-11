// Malformed-input fuzz harness for the peer-controlled public-key
// deserializers.
//
// A malicious protocol participant sends its Paillier, Ring-Pedersen and
// Damgard-Fujisaki public keys to the honest party as byte vectors, which the
// honest party's code parses in cmp_setup_service / mta. SECURITY-MODEL.md
// sections 4.3/4.4 require that a malformed peer message must not crash the
// honest co-signer or leak memory. This harness feeds those parsers a large
// corpus of corrupted and truncated inputs and asserts every call returns
// cleanly (NULL or a valid key) without crashing.
//
// Run under ASAN/LSAN: a crash or leak report is a finding; a clean NULL
// return is the expected rejection.

#include <tests/catch.hpp>

#include "crypto/commitments/damgard_fujisaki.h"
#include "crypto/commitments/ring_pedersen.h"
#include "crypto/paillier/paillier.h"

#include <openssl/rand.h>

#include <cstdint>
#include <cstring>
#include <vector>

namespace
{

std::vector<uint8_t> serialize_ring_pedersen(const ring_pedersen_public_t* pub)
{
    std::vector<uint8_t> buf(8192);
    uint32_t real = 0;
    REQUIRE(ring_pedersen_public_serialize(pub, buf.data(), buf.size(), &real) != nullptr);
    buf.resize(real);
    return buf;
}

std::vector<uint8_t> serialize_paillier(const paillier_public_key_t* pub)
{
    std::vector<uint8_t> buf(8192);
    uint32_t real = 0;
    REQUIRE(paillier_public_key_serialize(pub, buf.data(), buf.size(), &real) != nullptr);
    buf.resize(real);
    return buf;
}

std::vector<uint8_t> serialize_damgard_fujisaki(const damgard_fujisaki_public_t* pub)
{
    std::vector<uint8_t> buf(8192);
    uint32_t real = 0;
    REQUIRE(damgard_fujisaki_public_serialize(pub, buf.data(), buf.size(), &real) != nullptr);
    buf.resize(real);
    return buf;
}

// Deterministic pseudo-random corruption so failures reproduce.
uint32_t xorshift(uint32_t& state)
{
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    return state;
}

// Feeds `input` to every deserializer; a returned key is freed immediately.
// Any crash/leak surfaces under ASAN/LSAN.
void feed(const std::vector<uint8_t>& input)
{
    if (ring_pedersen_public_t* rp = ring_pedersen_public_deserialize(input.data(), (uint32_t)input.size()))
        ring_pedersen_free_public(rp);

    if (paillier_public_key_t* pk = paillier_public_key_deserialize(input.data(), (uint32_t)input.size()))
        paillier_free_public_key(pk);

    if (damgard_fujisaki_public_t* df = damgard_fujisaki_public_deserialize(input.data(), (uint32_t)input.size()))
        damgard_fujisaki_free_public(df);
}

} // namespace

TEST_CASE("deserializer_malformed_input")
{
    ring_pedersen_public_t* rp_pub = nullptr;
    ring_pedersen_private_t* rp_priv = nullptr;
    REQUIRE(ring_pedersen_generate_key_pair(1024, &rp_pub, &rp_priv) == RING_PEDERSEN_SUCCESS);

    paillier_public_key_t* p_pub = nullptr;
    paillier_private_key_t* p_priv = nullptr;
    REQUIRE(paillier_generate_key_pair(1024, &p_pub, &p_priv) == PAILLIER_SUCCESS);

    damgard_fujisaki_public_t* df_pub = nullptr;
    damgard_fujisaki_private_t* df_priv = nullptr;
    REQUIRE(damgard_fujisaki_generate_key_pair(1024, 2, &df_pub, &df_priv) == RING_PEDERSEN_SUCCESS);

    const std::vector<uint8_t> rp_valid = serialize_ring_pedersen(rp_pub);
    const std::vector<uint8_t> p_valid = serialize_paillier(p_pub);
    const std::vector<uint8_t> df_valid = serialize_damgard_fujisaki(df_pub);

    std::vector<std::vector<uint8_t>> seeds = {rp_valid, p_valid, df_valid};

    SECTION("valid serialization round-trips")
    {
        ring_pedersen_public_t* rp = ring_pedersen_public_deserialize(rp_valid.data(), (uint32_t)rp_valid.size());
        REQUIRE(rp != nullptr);
        ring_pedersen_free_public(rp);

        paillier_public_key_t* pk = paillier_public_key_deserialize(p_valid.data(), (uint32_t)p_valid.size());
        REQUIRE(pk != nullptr);
        paillier_free_public_key(pk);

        damgard_fujisaki_public_t* df = damgard_fujisaki_public_deserialize(df_valid.data(), (uint32_t)df_valid.size());
        REQUIRE(df != nullptr);
        damgard_fujisaki_free_public(df);
    }

    SECTION("empty, tiny and oversized buffers")
    {
        feed({});
        for (uint32_t n = 1; n <= 8; ++n)
            feed(std::vector<uint8_t>(n, 0xFF));
        for (auto& s : seeds)
            feed(std::vector<uint8_t>(s.size() + 4096, 0xAB));
        // all-zero and all-0xFF bodies of the real length
        for (auto& s : seeds)
        {
            feed(std::vector<uint8_t>(s.size(), 0x00));
            feed(std::vector<uint8_t>(s.size(), 0xFF));
        }
    }

    SECTION("single-byte corruptions across every position")
    {
        for (auto& s : seeds)
        {
            for (size_t i = 0; i < s.size(); ++i)
            {
                for (uint8_t mask : {(uint8_t)0x01, (uint8_t)0x80, (uint8_t)0xFF})
                {
                    std::vector<uint8_t> t = s;
                    t[i] ^= mask;
                    feed(t);
                }
            }
        }
    }

    SECTION("truncations at every length")
    {
        for (auto& s : seeds)
            for (size_t len = 0; len < s.size(); ++len)
                feed(std::vector<uint8_t>(s.begin(), s.begin() + len));
    }

    SECTION("randomized corruption corpus")
    {
        uint32_t state = 0xC0FFEEu;
        for (auto& s : seeds)
        {
            for (int iter = 0; iter < 2000; ++iter)
            {
                std::vector<uint8_t> t = s;
                const uint32_t mutations = 1 + (xorshift(state) % 16);
                for (uint32_t m = 0; m < mutations; ++m)
                {
                    const size_t idx = xorshift(state) % t.size();
                    t[idx] ^= (uint8_t)xorshift(state);
                }
                feed(t);
            }
        }
    }

    // MPC-001 regression: a well-formed key with a length prefix one byte short
    // of the buffer. The internal parse succeeds (the key is still large
    // enough), leaving only the trailing-byte assertion to catch the extra
    // byte. Assert-enabled builds abort here; NDEBUG builds silently accept.
    SECTION("MPC-001 length-prefix short by one")
    {
        for (auto& s : seeds)
        {
            std::vector<uint8_t> t = s;
            t[0] -= 1; // decrement the 4-byte little-endian length prefix
            feed(t);
        }
    }

    SECTION("MPC-001 trailing byte after a valid key")
    {
        for (auto& s : seeds)
        {
            std::vector<uint8_t> t = s;
            t.push_back(0xAB);
            feed(t);
        }
    }

    SECTION("random garbage of varying length")
    {
        uint32_t state = 0x1234567u;
        for (int iter = 0; iter < 4000; ++iter)
        {
            const size_t len = xorshift(state) % 2048;
            std::vector<uint8_t> t(len);
            for (auto& b : t)
                b = (uint8_t)xorshift(state);
            feed(t);
        }
    }

    ring_pedersen_free_public(rp_pub);
    ring_pedersen_free_private(rp_priv);
    paillier_free_public_key(p_pub);
    paillier_free_private_key(p_priv);
    damgard_fujisaki_free_public(df_pub);
    damgard_fujisaki_free_private(df_priv);
}
