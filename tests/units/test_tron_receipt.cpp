/*
 * SPDX-License-Identifier: LGPL-3.0-or-later
 * Copyright (c) 2026 Cryptnox SA
 */

/*
 * test_tron_receipt.cpp — host unit test for tron_json_receipt_check.
 *
 *   g++ -std=c++14 -Imain -Icryptnox-sdk-esp32/cryptnox-sdk-cpp \
 *       -I$IDF_PATH/components/json/cJSON -x c $IDF_PATH/components/json/cJSON/cJSON.c \
 *       -x c++ tests/units/test_tron_receipt.cpp -o test_tron_receipt && ./test_tron_receipt
 */

#include <assert.h>
#include <stdio.h>
#include <string>

#include "tron_json.cpp"

#define TXID  "5c504ed432cb51138bcf09aa5e8a410dd4a1e204ef84bfed1be16dfba1b22060"
#define USDT  "a614f803b6fd780986a42c78ec9c7f77e6ded13c"
#define PAYEE "cadddf4677544d0eb25e4f87cd978aa5de23ebc6"
#define FROM  "d4a5f19c1b9e0e2a1d5f0b3c4d5e6f708192a3b4"
#define TOPIC "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
#define AMT   "000000000000000000000000000000000000000000000000000000000016e360"

static const uint8_t USDT_B[20] = {
    0xa6, 0x14, 0xf8, 0x03, 0xb6, 0xfd, 0x78, 0x09, 0x86, 0xa4,
    0x2c, 0x78, 0xec, 0x9c, 0x7f, 0x77, 0xe6, 0xde, 0xd1, 0x3c };
static const uint8_t PAYEE_B[20] = {
    0xca, 0xdd, 0xdf, 0x46, 0x77, 0x54, 0x4d, 0x0e, 0xb2, 0x5e,
    0x4f, 0x87, 0xcd, 0x97, 0x8a, 0xa5, 0xde, 0x23, 0xeb, 0xc6 };

static std::string token_receipt(const char *id, const char *result,
                                 const std::string &logs)
{
    return std::string("{\"id\":\"") + id +
           "\",\"blockNumber\":1,\"receipt\":{\"result\":\"" + result +
           "\"},\"log\":[" + logs + "]}";
}

static std::string log(const char *addr, const char *payee, const char *amt)
{
    return std::string("{\"address\":\"") + addr +
           "\",\"topics\":[\"" TOPIC "\",\"000000000000000000000000" FROM
           "\",\"000000000000000000000000" + payee +
           "\"],\"data\":\"" + amt + "\"}";
}

static tron_json_receipt_t check_token(const std::string &r, uint64_t amount = 1500000U)
{
    const eth_receipt_expect_t want = { TXID, USDT_B, PAYEE_B, amount };
    return tron_json_receipt_check(r.c_str(), &want);
}

static tron_json_receipt_t check_native(const std::string &r)
{
    const eth_receipt_expect_t want = { TXID, NULL, NULL, 0U };
    return tron_json_receipt_check(r.c_str(), &want);
}

int main(void)
{
    const std::string good = log(USDT, PAYEE, AMT);

    assert(check_token(token_receipt(TXID, "SUCCESS", good)) ==
           TRON_JSON_RECEIPT_SUCCESS);

    /* Missing receipt.result on a token call is not a payment. */
    assert(check_token(std::string("{\"id\":\"") + TXID +
                       "\",\"blockNumber\":1,\"log\":[" + good + "]}") ==
           TRON_JSON_RECEIPT_MISMATCH);

    /* Contract reverted. */
    assert(check_token(token_receipt(TXID, "REVERT", good)) ==
           TRON_JSON_RECEIPT_FAILED);
    assert(check_token(std::string("{\"id\":\"") + TXID +
                       "\",\"blockNumber\":1,\"result\":\"FAILED\","
                       "\"receipt\":{\"result\":\"OUT_OF_ENERGY\"}}") ==
           TRON_JSON_RECEIPT_FAILED);

    /* Wrong payee, amount, or contract. */
    assert(check_token(token_receipt(TXID, "SUCCESS",
                                     log(USDT, FROM, AMT))) ==
           TRON_JSON_RECEIPT_MISMATCH);
    assert(check_token(token_receipt(TXID, "SUCCESS", good), 1U) ==
           TRON_JSON_RECEIPT_MISMATCH);
    assert(check_token(token_receipt(TXID, "SUCCESS",
                                     log("0000000000000000000000000000000000000001",
                                         PAYEE, AMT))) ==
           TRON_JSON_RECEIPT_MISMATCH);

    /* Someone else's txid. */
    assert(check_token(token_receipt(
               "1111111111111111111111111111111111111111111111111111111111111111",
               "SUCCESS", good)) == TRON_JSON_RECEIPT_MISMATCH);

    /* A block but no id: the receipt is not tied to our transaction, so it is
     * no evidence at all - on the native path nothing else is checked. */
    assert(check_native("{\"blockNumber\":9}") == TRON_JSON_RECEIPT_MISMATCH);
    assert(check_native("{\"id\":123,\"blockNumber\":9}") ==
           TRON_JSON_RECEIPT_MISMATCH);
    assert(check_token(std::string("{\"blockNumber\":1,\"receipt\":{\"result\":"
                                   "\"SUCCESS\"},\"log\":[") + good + "]}") ==
           TRON_JSON_RECEIPT_MISMATCH);

    /* Empty object: still pending. */
    assert(check_token("{}") == TRON_JSON_RECEIPT_PENDING);

    /* Native TRX: blockNumber is enough; receipt.result may be absent. */
    assert(check_native(std::string("{\"id\":\"") + TXID +
                        "\",\"blockNumber\":9}") == TRON_JSON_RECEIPT_SUCCESS);
    assert(check_native(std::string("{\"id\":\"") + TXID +
                        "\",\"blockNumber\":9,\"receipt\":{\"result\":\"SUCCESS\"}}") ==
           TRON_JSON_RECEIPT_SUCCESS);
    assert(check_native(std::string("{\"id\":\"") + TXID +
                        "\",\"blockNumber\":9,\"receipt\":{\"result\":\"REVERT\"}}") ==
           TRON_JSON_RECEIPT_FAILED);

    printf("tron_receipt OK\n");
    return 0;
}
