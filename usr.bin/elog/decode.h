/*-
 * Copyright (c) 2026 Netflix, Inc.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#ifndef _ELOG_DECODE_H_
#define _ELOG_DECODE_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Runtime interpreter for eventlog decode blobs (see
 * sys/sys/eventlog_decode.h).  A decode_provider is the parsed, in-memory
 * form of one provider's blob; it replaces the per-provider C decoders that
 * elog used to compile in.
 */
struct decode_provider;

/*
 * Parse a decode blob into a decode_provider.  The blob bytes are copied, so
 * the caller may free the input afterwards.  Returns NULL on malformed input.
 */
struct decode_provider *decode_provider_parse(const unsigned char *blob,
    size_t len);
void decode_provider_free(struct decode_provider *dp);

/* The provider name recorded in the blob. */
const char *decode_provider_name(const struct decode_provider *dp);

/*
 * Format an event payload into buf as human-readable text.  Returns the
 * number of characters that would have been written (snprintf semantics), or
 * -1 if the event id is unknown to this provider.
 */
int decode_format_payload(const struct decode_provider *dp, uint32_t event_id,
    const void *payload, size_t payload_size, char *buf, size_t bufsize);

/* Map an event id to its name, or NULL if unknown. */
const char *decode_event_id_to_name(const struct decode_provider *dp,
    uint32_t event_id);

/* Resolve a keyword name (case-insensitive) to its bitmask, or 0 if unknown. */
uint32_t decode_keyword_from_string(const struct decode_provider *dp,
    const char *name);

/*
 * A single decoded field value.  For integer/pointer fields, "u" holds the
 * raw little-endian value (sign-extended for signed types); for address and
 * char-array fields, "ptr"/"len" point into the supplied payload.
 */
struct decode_value {
	int		type;		/* EVENTLOG_DECODE_TYPE_* */
	int		annotation;	/* EVENTLOG_DECODE_ANNOT_* */
	uint64_t	u;
	const void     *ptr;
	uint16_t	len;
};

/*
 * Extract a named field from an event payload.  Returns false if the event or
 * field is unknown, or the field lies outside the payload.
 */
bool decode_get_field(const struct decode_provider *dp, uint32_t event_id,
    const char *field_name, const void *payload, size_t payload_size,
    struct decode_value *out);

#endif /* _ELOG_DECODE_H_ */
