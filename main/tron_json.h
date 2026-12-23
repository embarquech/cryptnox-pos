/*
 * SPDX-License-Identifier: LGPL-3.0-or-later
 * Copyright (c) 2026 Cryptnox SA
 */

/**
 * @file tron_json.h
 * @ingroup tron
 * @brief Host-testable parse of @c gettransactioninfobyid — same role as
 *        @ref eth_json_receipt_check.
 */

#ifndef TRON_JSON_H
#define TRON_JSON_H

#include "eth_json.h"   /* eth_receipt_expect_t */

#ifdef __cplusplus
extern "C" {
#endif

/** @brief Verdict for a Tron @c gettransactioninfobyid body. */
typedef enum {
    TRON_JSON_RECEIPT_ERROR = 0, /**< Not JSON, or an unexpected shape.        */
    TRON_JSON_RECEIPT_PENDING,   /**< Empty object — not in a block yet.       */
    TRON_JSON_RECEIPT_SUCCESS,   /**< Mined, executed, and it is our payment.  */
    TRON_JSON_RECEIPT_FAILED,    /**< Mined but the contract did not succeed.  */
    TRON_JSON_RECEIPT_MISMATCH,  /**< Mined, but not the payment we asked for. */
} tron_json_receipt_t;

/**
 * @brief Decide whether a Tron receipt is our payment.
 *
 * Fail closed:
 * - a TRC-20 sale (@p want->payee set) needs @c receipt.result == "SUCCESS"
 *   and a @c Transfer log from the token contract to the payee for the amount;
 * - a native TRX sale needs a @c blockNumber, and if @c receipt.result is
 *   present it must be @c SUCCESS (native transfers often omit it).
 *
 * A node that omits @c receipt.result on a token call cannot mint an Approved.
 *
 * @param[in] resp NUL-terminated HTTP body.
 * @param[in] want The payment this terminal broadcast. @c tx_hash is 64 hex
 *                 (optional @c 0x). @c to is the token contract, or unused
 *                 when @c payee is NULL.
 */
tron_json_receipt_t tron_json_receipt_check(const char *resp,
                                            const eth_receipt_expect_t *want);

#ifdef __cplusplus
}
#endif

#endif /* TRON_JSON_H */
