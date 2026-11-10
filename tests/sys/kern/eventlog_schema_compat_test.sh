#
# Copyright (c) 2026 Netflix, Inc.
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Tests for eventlog_schema_compat.pl: apply one edit to a base schema
# and check whether the tool accepts or rejects it.
#

atf_test_case edits
edits_head()
{
	atf_set descr "Compatible edits pass and breaking edits fail"
	atf_set require.progs perl
}
edits_body()
{
	tool="$(atf_get_srcdir)/eventlog_schema_compat.pl"
	failed=0

	cat > base.src <<'SCHEMA'
/*
 * STRUCT COMMENTED a:uint32_t
 */
PROVIDER demo

# Line comment
KEYWORD DATA 1
KEYWORD META 2

ENUM state 0:CLOSED 1:OPEN
FLAG flags 1:SYN 2:ACK

STRUCT HDR
    seq:uint32_t
    port:uint16_t:ntohs
    state:uint8_t:enum_state
    name:char[16]
    flags:uint16_t:flag_flags
STRUCT STACK
    depth:uint8_t
    frames:uint64_t[depth:64]

EVENT HDR    0  INFO     DATA  HDR
    "hdr seq=%1 state=%2"
EVENT STACK  1  VERBOSE  META  STACK
    "stack depth=%1"
EVENT PING   2  INFO     META  NONE
    "ping"
SCHEMA

	# check <expect: ok|break> <description> <sed expression> [<option>]
	check() {
		expect=$1 desc=$2 expr=$3 opt=${4:-}
		sed -e "${expr}" base.src > new.src
		if cmp -s base.src new.src && [ "${desc}" != identical ]; then
			echo "FAIL: ${desc}: sed expression changed nothing"
			failed=$((failed + 1))
			return
		fi
		rc=0
		perl "${tool}" ${opt} --files base.src new.src > out 2>&1 ||
		    rc=$?
		case ${rc} in
		0) got=ok ;;
		1) got=break ;;
		*) got="error (exit ${rc})" ;;
		esac
		if [ "${got}" != "${expect}" ]; then
			echo "FAIL: ${desc}: expected ${expect}, got ${got}"
			sed 's/^/    /' out
			failed=$((failed + 1))
		fi
	}

	check ok    identical               's/x/x/'
	check ok    "append field"          '/^    flags:uint16_t:flag_flags$/a\
    extra:uint64_t'
	check ok    "add struct and event"  '$a\
STRUCT NEW a:uint32_t\
EVENT NEW 3 INFO DATA NEW "new a=%1"'
	check ok    "add enum value"        's/1:OPEN/& 2:LISTEN/'
	check ok    "add flag value"        's/2:ACK/& 4:FIN/'
	check ok    "NONE gains a struct"   's/META  NONE/META  HDR/'
	check ok    "grow varlen max"       's/depth:64/depth:128/'
	check ok    "change level/keyword"  's/^EVENT HDR    0  INFO     DATA/EVENT HDR 0 VERBOSE DATA,META/'
	check ok    "change print format"   's/"hdr seq=%1 state=%2"/"hdr %1"/'
	check ok    "hex spelling"          's/2:ACK/0x02:ACK/;s/^EVENT PING   2/EVENT PING   0x2/'
	check ok    "add hex annotation"    's/seq:uint32_t/seq:uint32_t:hex/'
	check ok    "deprecate an event"    '/^EVENT PING/i\
DEPRECATED PING'
	check ok    "edit comment"          's/# Line comment/# Other comment/'

	check break "remove event"          '/^EVENT PING/,/"ping"/d'
	check break "change event id"       's/^EVENT STACK  1/EVENT STACK  7/'
	check break "duplicate event id"    's/^EVENT PING   2/EVENT PING   1/'
	check break "change event struct"   's/META  STACK$/META  HDR/'
	check break "remove struct"         '/^STRUCT STACK/,/frames:/d;/^EVENT STACK/,/"stack/d'
	check break "remove last field"     '/^    flags:uint16_t:flag_flags$/d'
	check break "retype field"          's/seq:uint32_t/seq:uint64_t/'
	check break "rename field"          's/seq:uint32_t/sequence:uint32_t/'
	check break "insert field"          '/^    seq:uint32_t$/i\
    pad:uint8_t'
	check break "resize char array"     's/name:char\[16\]/name:char[32]/'
	check break "change annotation"     's/state:uint8_t:enum_state/state:uint8_t/'
	check break "drop ntohs"            's/port:uint16_t:ntohs/port:uint16_t/'
	check break "ntohs to hex"          's/port:uint16_t:ntohs/port:uint16_t:hex/'
	check break "unknown type"          '/^    flags:uint16_t:flag_flags$/a\
    extra:uint24_t'
	check break "unknown type, --warn-only" '/^    flags:uint16_t:flag_flags$/a\
    extra:uint24_t' --warn-only
	check break "shrink varlen max"     's/depth:64/depth:32/'
	check break "remove enum value"     's/ 1:OPEN//'
	check break "rename enum value"     's/1:OPEN/1:OPENED/'
	check break "remove flag"           '/^FLAG flags/d;s/:flag_flags//'
	check break "rename provider"       's/^PROVIDER demo/PROVIDER demo2/'

	check ok    "--warn-only"           's/seq:uint32_t/seq:uint64_t/' --warn-only
	check ok    "--warn-only=demo"      's/seq:uint32_t/seq:uint64_t/' --warn-only=other,demo
	check break "--warn-only=other"     's/seq:uint32_t/seq:uint64_t/' --warn-only=other

	[ "${failed}" -eq 0 ] || atf_fail "${failed} check(s) failed"
}

atf_init_test_cases()
{
	atf_add_test_case edits
}
