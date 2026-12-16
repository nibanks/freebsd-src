#
# Copyright (c) 2026 Netflix, Inc.
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Tests for eventlog_gen.awk: demo_eventlog_schema.src must generate
# demo_eventlog.h.out exactly, and each broken edit of it must fail with the
# expected message.
#

gen()
{
	awk -f "$(atf_get_srcdir)/eventlog_gen.awk" "$@"
}

# demo_eventlog.h.out is stored without trailing whitespace.
strip()
{
	sed 's/[[:space:]]*$//' "$1"
}

atf_test_case golden
golden_head()
{
	atf_set descr "demo_eventlog_schema.src generates demo_eventlog.h.out"
}
golden_body()
{
	atf_check awk -f "$(atf_get_srcdir)/eventlog_gen.awk" \
	    "$(atf_get_srcdir)/demo_eventlog_schema.src" -h -o demo_eventlog.h
	strip demo_eventlog.h > demo_eventlog.h.stripped
	atf_check -o empty diff -u "$(atf_get_srcdir)/demo_eventlog.h.out" \
	    demo_eventlog.h.stripped
}

atf_test_case errors
errors_head()
{
	atf_set descr "Broken schemas fail with the expected message"
}
errors_body()
{
	src="$(atf_get_srcdir)/demo_eventlog_schema.src"
	failed=0

	# check <description> <expected error> <sed expression>
	check() {
		desc=$1 want=$2 expr=$3
		mkdir -p bad
		sed -e "${expr}" "${src}" > bad/demo_eventlog_schema.src
		rm -f bad/out.h
		if gen bad/demo_eventlog_schema.src -h -o bad/out.h 2> err; then
			echo "FAIL: ${desc}: generator succeeded"
			failed=$((failed + 1))
		elif ! grep -qF -- "${want}" err; then
			echo "FAIL: ${desc}: expected \"${want}\", got:"
			sed 's/^/    /' err
			failed=$((failed + 1))
		elif [ -e bad/out.h ]; then
			echo "FAIL: ${desc}: left a partial header behind"
			failed=$((failed + 1))
		fi
	}

	check "provider/file mismatch" 'does not match file name' 's/^PROVIDER demo/PROVIDER other/'
	check "duplicate provider"     'PROVIDER already defined' '/^PROVIDER/p'
	check "missing provider"       'PROVIDER must be defined' '/^PROVIDER/d'
	check "decimal keyword in v2" \
	    'KEYWORD DATA value 1 must be a hex mask' \
	    's/^KEYWORD DATA  0x0001/KEYWORD DATA 1/'
	check "VERSION after PROVIDER" 'VERSION must appear once, before PROVIDER' '/^VERSION 2/d;/^PROVIDER/a\
VERSION 2'
	check "duplicate VERSION"      'VERSION must appear once, before PROVIDER' '/^VERSION 2/p'
	check "future VERSION"         'schema VERSION 3 is not supported' 's/^VERSION 2/VERSION 3/'
	check "unknown directive"      ':36: Unknown directive: EVNET' 's/^EVENT HDR /EVNET HDR /'
	check "stray indented line"    ':8: Continuation line without a directive' '8s/.*/    stray/'
	check "short EVENT"            'Invalid EVENT line' 's/  HDR    "hdr seq=%1 state=%3"//'
	check "unknown level"          'Unknown level DEBUG for event HDR' 's/^EVENT HDR    0  INFO/EVENT HDR 0 DEBUG/'
	check "unknown keyword"        'Unknown keyword in event HDR: NOPE' 's/  DATA       HDR/ DATA,NOPE HDR/'
	check "unknown struct"         'Struct NOPE not found for event HDR' 's/DATA       HDR  /DATA NOPE /'
	check "undefined DEPRECATED"   'DEPRECATED event NOPE is not defined' 's/^DEPRECATED OLD/DEPRECATED NOPE/'
	check "bad enum value"         'Invalid enum value definition: 2' 's/1:OPEN/& 2/'
	check "bad annotation"         'Invalid annotation: bogus' 's/seq:uint32_t:hex/seq:uint32_t:bogus/'
	check "unknown enum"           'Unknown ENUM nope in STRUCT HDR' 's/enum_state/enum_nope/'
	check "unknown type"           'Unknown type: float' 's/x:uint32_t/x:float/'
	check "varlen not last"        'must be the last field' 's/frames:uint64_t\[depth:64\]/& extra:uint8_t/'
	check "varlen count missing"   "count field 'nope' not found" 's/\[depth:64\]/[nope:64]/'
	check "varlen count signed"    'must be an unsigned scalar (got int32_t)' 's/\[depth:64\]/[tid:64]/'
	check "varlen zero max"        'Invalid varlen max: 0' 's/\[depth:64\]/[depth:0]/'
	check "varlen char element"    'may not use char/char[] element type' 's/frames:uint64_t\[/frames:char[/'
	check "unclosed bracket"       "missing ']'" 's/name:char\[16\]/name:char[16/'

	[ "${failed}" -eq 0 ] || atf_fail "${failed} check(s) failed"
}

atf_test_case version1
version1_head()
{
	atf_set descr "Version 1 schemas still read decimal keywords"
}
version1_body()
{
	# Below 16 a decimal keyword is a bit position, 16 and above a mask.
	# The header must not change.
	mkdir v1
	sed -e '/^VERSION 2/d' -e 's/^KEYWORD DATA  0x0001/KEYWORD DATA 1/' \
	    -e 's/^KEYWORD META  0x0002/KEYWORD META 2/' \
	    -e 's/^KEYWORD BULK  0x0020/KEYWORD BULK 32/' \
	    "$(atf_get_srcdir)/demo_eventlog_schema.src" \
	    > v1/demo_eventlog_schema.src
	atf_check awk -f "$(atf_get_srcdir)/eventlog_gen.awk" \
	    v1/demo_eventlog_schema.src -h -o v1.h
	strip v1.h > v1.h.stripped
	atf_check cmp -s "$(atf_get_srcdir)/demo_eventlog.h.out" v1.h.stripped
}

atf_init_test_cases()
{
	atf_add_test_case golden
	atf_add_test_case errors
	atf_add_test_case version1
}
