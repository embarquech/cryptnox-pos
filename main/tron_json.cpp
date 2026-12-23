/*
 * SPDX-License-Identifier: LGPL-3.0-or-later
 * Copyright (c) 2026 Cryptnox SA
 */

/**
 * @file tron_json.cpp
 * @brief Parse of Tron @c gettransactioninfobyid — cJSON only, host-tested.
 */

#include "tron_json.h"

#include <string.h>

#include "cJSON.h"

/* keccak256("Transfer(address,address,uint256)") without 0x — TronGrid omits it. */
static const char TRANSFER_TOPIC[] =
    "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

static char lc(char c)
{
    return ((c >= 'A') && (c <= 'Z')) ? static_cast<char>(c + ('a' - 'A')) : c;
}

static const char *skip_0x(const char *s)
{
    if ((s[0] == '0') && ((s[1] == 'x') || (s[1] == 'X'))) { return s + 2; }
    return s;
}

/** @brief Hex strings equal, ignoring case and an optional 0x on either side. */
static bool hex_eq(const char *a, const char *b)
{
    if ((a == NULL) || (b == NULL)) { return false; }
    a = skip_0x(a);
    b = skip_0x(b);
    size_t i = 0U;
    for (; (a[i] != '\0') && (b[i] != '\0'); i++) {
        if (lc(a[i]) != lc(b[i])) { return false; }
    }
    return (a[i] == '\0') && (b[i] == '\0');
}

static int nibble(char c)
{
    if ((c >= '0') && (c <= '9')) { return c - '0'; }
    if ((c >= 'a') && (c <= 'f')) { return (c - 'a') + 10; }
    if ((c >= 'A') && (c <= 'F')) { return (c - 'A') + 10; }
    return -1;
}

/**
 * @brief Last 20 bytes of a hex field (optional 0x, optional 41-prefix).
 *
 * TronGrid logs use 40 hex chars; some nodes emit the 21-byte "41..." form or
 * a 32-byte topic word. All of those end with the 20-byte key hash.
 */
static bool hex_tail20(const char *hex, uint8_t out[20])
{
    if (hex == NULL) { return false; }
    hex = skip_0x(hex);
    size_t n = strlen(hex);
    if ((n == 42U) && (lc(hex[0]) == '4') && (lc(hex[1]) == '1')) {
        hex += 2;
        n = 40U;
    }
    if ((n < 40U) || ((n % 2U) != 0U)) { return false; }
    const char *p = hex + (n - 40U);
    for (size_t i = 0U; i < 20U; i++) {
        const int hi = nibble(p[i * 2U]);
        const int lo = nibble(p[(i * 2U) + 1U]);
        if ((hi < 0) || (lo < 0)) { return false; }
        out[i] = static_cast<uint8_t>((static_cast<unsigned>(hi) << 4U) |
                                      static_cast<unsigned>(lo));
    }
    return true;
}

static bool addr20_eq(const char *hex, const uint8_t want[20])
{
    uint8_t got[20];
    if (!hex_tail20(hex, got)) { return false; }
    return memcmp(got, want, 20U) == 0;
}

/** @brief 32-byte data word equals @p amount as a big-endian uint64 in the tail. */
static bool data_is_amount(const char *hex, uint64_t amount)
{
    uint8_t raw[32];
    if (hex == NULL) { return false; }
    hex = skip_0x(hex);
    if (strlen(hex) != 64U) { return false; }
    for (size_t i = 0U; i < 32U; i++) {
        const int hi = nibble(hex[i * 2U]);
        const int lo = nibble(hex[(i * 2U) + 1U]);
        if ((hi < 0) || (lo < 0)) { return false; }
        raw[i] = static_cast<uint8_t>((static_cast<unsigned>(hi) << 4U) |
                                      static_cast<unsigned>(lo));
    }
    for (size_t i = 0U; i < 24U; i++) {
        if (raw[i] != 0U) { return false; }
    }
    uint64_t v = 0U;
    for (size_t i = 24U; i < 32U; i++) {
        v = (v << 8U) | raw[i];
    }
    return v == amount;
}

static bool has_trc20_transfer(const cJSON *logs, const uint8_t *token,
                               const uint8_t *payee, uint64_t amount)
{
    const cJSON *log = NULL;
    cJSON_ArrayForEach(log, logs) {
        const cJSON *topics = cJSON_GetObjectItemCaseSensitive(log, "topics");
        const cJSON *addr   = cJSON_GetObjectItemCaseSensitive(log, "address");
        const cJSON *data   = cJSON_GetObjectItemCaseSensitive(log, "data");
        if (!cJSON_IsString(addr) || !cJSON_IsArray(topics) ||
            (cJSON_GetArraySize(topics) != 3) || !cJSON_IsString(data)) {
            continue;
        }
        if (!addr20_eq(addr->valuestring, token)) { continue; }
        const cJSON *t0 = cJSON_GetArrayItem(topics, 0);
        const cJSON *t2 = cJSON_GetArrayItem(topics, 2);
        if (!cJSON_IsString(t0) || !hex_eq(t0->valuestring, TRANSFER_TOPIC)) {
            continue;
        }
        if (!cJSON_IsString(t2) || !addr20_eq(t2->valuestring, payee)) {
            continue;
        }
        if (data_is_amount(data->valuestring, amount)) { return true; }
    }
    return false;
}

tron_json_receipt_t tron_json_receipt_check(const char *resp,
                                            const eth_receipt_expect_t *want)
{
    if ((resp == NULL) || (want == NULL) || (want->tx_hash == NULL)) {
        return TRON_JSON_RECEIPT_ERROR;
    }

    cJSON *root = cJSON_Parse(resp);
    if (!cJSON_IsObject(root)) {
        cJSON_Delete(root);
        return TRON_JSON_RECEIPT_ERROR;
    }

    const cJSON *id    = cJSON_GetObjectItemCaseSensitive(root, "id");
    const cJSON *block = cJSON_GetObjectItemCaseSensitive(root, "blockNumber");
    const cJSON *fail  = cJSON_GetObjectItemCaseSensitive(root, "result");
    const cJSON *rcpt  = cJSON_GetObjectItemCaseSensitive(root, "receipt");
    const cJSON *rres  = cJSON_IsObject(rcpt)
                         ? cJSON_GetObjectItemCaseSensitive(rcpt, "result")
                         : NULL;

    tron_json_receipt_t verdict = TRON_JSON_RECEIPT_PENDING;

    if (cJSON_IsString(fail) && (fail->valuestring != NULL) &&
        (strcmp(fail->valuestring, "FAILED") == 0)) {
        verdict = TRON_JSON_RECEIPT_FAILED;
    } else if (cJSON_IsString(rres) && (rres->valuestring != NULL) &&
               (strcmp(rres->valuestring, "SUCCESS") != 0)) {
        verdict = TRON_JSON_RECEIPT_FAILED;
    } else if (!cJSON_IsNumber(block)) {
        verdict = TRON_JSON_RECEIPT_PENDING;
    } else if (!cJSON_IsString(id) || !hex_eq(id->valuestring, want->tx_hash)) {
        /* The id is what binds this receipt to the transaction we broadcast,
         * and a txid commits to the destination and the value. A node that
         * answers with a block but no id has told us nothing about OUR
         * payment - on the native path there is nothing else left to check. */
        verdict = TRON_JSON_RECEIPT_MISMATCH;
    } else if (want->payee != NULL) {
        /* TRC-20: receipt.result must be present and SUCCESS, and the log
         * must show our Transfer. A node that drops either cannot Approve. */
        const cJSON *logs = cJSON_GetObjectItemCaseSensitive(root, "log");
        if (!cJSON_IsString(rres) || (rres->valuestring == NULL) ||
            (strcmp(rres->valuestring, "SUCCESS") != 0) ||
            (want->to == NULL) ||
            !has_trc20_transfer(logs, want->to, want->payee, want->amount)) {
            verdict = TRON_JSON_RECEIPT_MISMATCH;
        } else {
            verdict = TRON_JSON_RECEIPT_SUCCESS;
        }
    } else {
        /* Native TRX: mined, not FAILED, and receipt.result is SUCCESS or
         * omitted (TransferContract often has no contract result field). */
        verdict = TRON_JSON_RECEIPT_SUCCESS;
    }

    cJSON_Delete(root);
    return verdict;
}
