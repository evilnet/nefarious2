/*
 * ircd_string_cmocka.c - CMocka unit tests for IRC string utilities
 *
 * Tests various string manipulation functions used throughout the IRC daemon.
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <time.h>
#include <cmocka.h>

#include "ircd_defs.h"
#include "ircd_string.h"
#include "ircd_chattr.h"


/* ========== ircd_strncpy ========== */

static void test_ircd_strncpy_normal(void **state)
{
    (void)state;
    char dest[32];

    /* Normal copy */
    ircd_strncpy(dest, "hello", sizeof(dest));
    assert_string_equal(dest, "hello");

    /* Copy with exact size */
    ircd_strncpy(dest, "world", 6);
    assert_string_equal(dest, "world");
}

static void test_ircd_strncpy_truncation(void **state)
{
    (void)state;
    char dest[8];

    /* Source longer than dest - should truncate.  ircd_strncpy is strlcpy-like:
     * the size arg is the FULL buffer size and it writes at most size-1 chars
     * + NUL, so an 8-byte dest yields a 7-char result. */
    ircd_strncpy(dest, "hello world", sizeof(dest));
    assert_int_equal(strlen(dest), 7);
}

static void test_ircd_strncpy_empty(void **state)
{
    (void)state;
    char dest[32];

    /* Empty string copy */
    ircd_strncpy(dest, "", sizeof(dest));
    assert_string_equal(dest, "");
    assert_int_equal(strlen(dest), 0);
}


/* ========== ircd_strcmp (case-insensitive IRC comparison) ========== */

static void test_ircd_strcmp_equal(void **state)
{
    (void)state;

    /* Same case */
    assert_int_equal(0, ircd_strcmp("hello", "hello"));
    assert_int_equal(0, ircd_strcmp("HELLO", "HELLO"));
    assert_int_equal(0, ircd_strcmp("", ""));

    /* Different case - should still be equal for IRC */
    assert_int_equal(0, ircd_strcmp("hello", "HELLO"));
    assert_int_equal(0, ircd_strcmp("HeLLo", "hElLO"));
    assert_int_equal(0, ircd_strcmp("Nick123", "NICK123"));
}

static void test_ircd_strcmp_not_equal(void **state)
{
    (void)state;

    assert_int_not_equal(0, ircd_strcmp("hello", "world"));
    assert_int_not_equal(0, ircd_strcmp("abc", "abcd"));
    assert_int_not_equal(0, ircd_strcmp("abcd", "abc"));
    assert_int_not_equal(0, ircd_strcmp("", "x"));
}

static void test_ircd_strcmp_irc_special_chars(void **state)
{
    (void)state;

    /* IRC treats {}|^ as lowercase of []\~ */
    /* These should be considered equal */
    assert_int_equal(0, ircd_strcmp("[", "{"));
    assert_int_equal(0, ircd_strcmp("]", "}"));
    assert_int_equal(0, ircd_strcmp("\\", "|"));
    assert_int_equal(0, ircd_strcmp("~", "^"));

    /* Mixed with regular chars */
    assert_int_equal(0, ircd_strcmp("nick[away]", "nick{away}"));
}


/* ========== ircd_strncmp ========== */

static void test_ircd_strncmp_basic(void **state)
{
    (void)state;

    /* Compare first n characters */
    assert_int_equal(0, ircd_strncmp("hello", "hello world", 5));
    assert_int_equal(0, ircd_strncmp("HELLO", "hello", 5));
    assert_int_equal(0, ircd_strncmp("abcdef", "abcxyz", 3));

    assert_int_not_equal(0, ircd_strncmp("abcdef", "abcxyz", 4));
}


/* ========== unique_name_vector ========== */

static void test_unique_name_vector_basic(void **state)
{
    (void)state;
    char *vector[20];
    char *names;
    int count;

    /* Basic comma-separated list */
    names = strdup("a,b,c");
    count = unique_name_vector(names, ',', vector, 20);
    assert_int_equal(count, 3);
    assert_string_equal(vector[0], "a");
    assert_string_equal(vector[1], "b");
    assert_string_equal(vector[2], "c");
    free(names);
}

static void test_unique_name_vector_duplicates(void **state)
{
    (void)state;
    char *vector[20];
    char *names;
    int count;

    /* Duplicates should be removed (case-insensitive) */
    names = strdup("a,b,a,c,B,C");
    count = unique_name_vector(names, ',', vector, 20);
    assert_int_equal(count, 3);  /* Only a, b, c should remain */
    free(names);
}

static void test_unique_name_vector_empty_elements(void **state)
{
    (void)state;
    char *vector[20];
    char *names;
    int count;

    /* Empty elements should be skipped */
    names = strdup(",,,a,,b,,");
    count = unique_name_vector(names, ',', vector, 20);
    assert_int_equal(count, 2);
    free(names);
}

static void test_unique_name_vector_single(void **state)
{
    (void)state;
    char *vector[20];
    char *names;
    int count;

    /* Single element */
    names = strdup("foo");
    count = unique_name_vector(names, ',', vector, 20);
    assert_int_equal(count, 1);
    assert_string_equal(vector[0], "foo");
    free(names);
}

static void test_unique_name_vector_empty(void **state)
{
    (void)state;
    char *vector[20];
    char *names;
    int count;

    /* Empty string */
    names = strdup("");
    count = unique_name_vector(names, ',', vector, 20);
    assert_int_equal(count, 0);
    free(names);
}

static void test_unique_name_vector_limit(void **state)
{
    (void)state;
    char *vector[5];
    char *names;
    int count;

    /* More elements than vector can hold */
    names = strdup("a,b,c,d,e,f,g,h");
    count = unique_name_vector(names, ',', vector, 5);
    assert_true(count <= 5);  /* Should not exceed limit */
    free(names);
}


/* ========== token_vector ========== */

static void test_token_vector_basic(void **state)
{
    (void)state;
    char *vector[20];
    char *names;
    int count;

    /* Unlike unique_name_vector, keeps duplicates and empty elements */
    names = strdup("a,b,c");
    count = token_vector(names, ',', vector, 20);
    assert_int_equal(count, 3);
    free(names);
}


/* ========== EmptyString macro ========== */

static void test_EmptyString_macro(void **state)
{
    (void)state;
    const char *null_str = NULL;
    const char *empty_str = "";
    const char *x_str = "x";
    const char *hello_str = "hello";

    /* Use variables to avoid macro expansion issues with assert_true */
    assert_int_not_equal(0, EmptyString(null_str));
    assert_int_not_equal(0, EmptyString(empty_str));
    assert_int_equal(0, EmptyString(x_str));
    assert_int_equal(0, EmptyString(hello_str));
}

/* The argument is an expression: EmptyString(s + 1) tests *(s + 1), not
 * *s + 1 (the macro parenthesizes its argument where it dereferences it). */
static void test_EmptyString_expression_argument(void **state)
{
    (void)state;
    const char *null_str = NULL;
    const char *empty_str = "";
    const char *a_str = "a";
    const char *ab_str = "ab";

    assert_int_not_equal(0, EmptyString(a_str + 1));
    assert_int_equal(0, EmptyString(ab_str + 1));
    /* a plain name, as before */
    assert_int_not_equal(0, EmptyString(null_str));
    assert_int_not_equal(0, EmptyString(empty_str));
    assert_int_equal(0, EmptyString(a_str));
}


/* ========== string_has_wildcards ========== */

static void test_string_has_wildcards(void **state)
{
    (void)state;

    /* Strings with wildcards */
    assert_true(string_has_wildcards("*"));
    assert_true(string_has_wildcards("hello*"));
    assert_true(string_has_wildcards("?"));
    assert_true(string_has_wildcards("a?b"));
    assert_true(string_has_wildcards("*?*"));

    /* Strings without wildcards */
    assert_false(string_has_wildcards("hello"));
    assert_false(string_has_wildcards(""));
    assert_false(string_has_wildcards("test123"));
}


/* ========== ParseInterval ========== */

static void test_ParseInterval_seconds(void **state)
{
    (void)state;

    /* Plain numbers are seconds */
    assert_int_equal(60, ParseInterval("60"));
    assert_int_equal(3600, ParseInterval("3600"));
    assert_int_equal(0, ParseInterval("0"));
}

static void test_ParseInterval_with_units(void **state)
{
    (void)state;

    /* Minutes */
    assert_int_equal(60, ParseInterval("1m"));
    assert_int_equal(300, ParseInterval("5m"));

    /* Hours */
    assert_int_equal(3600, ParseInterval("1h"));
    assert_int_equal(7200, ParseInterval("2h"));

    /* Days */
    assert_int_equal(86400, ParseInterval("1d"));
    assert_int_equal(172800, ParseInterval("2d"));

    /* Weeks */
    assert_int_equal(604800, ParseInterval("1w"));
}

static void test_ParseInterval_combined(void **state)
{
    (void)state;

    /* Combined intervals */
    assert_int_equal(3661, ParseInterval("1h1m1"));  /* 1 hour + 1 min + 1 sec */
    assert_int_equal(90061, ParseInterval("1d1h1m1")); /* 1 day + 1 hour + 1 min + 1 sec */
}


/* ========== is_timestamp ========== */

/* Test is_timestamp - checks if string contains only digits (and dots).
 * Note: ircu implementation returns true for empty string because the loop
 * "while (IsDigit(*str)) ++str" immediately hits NUL, then "*str == '\0'"
 * returns true. This is vacuous truth - callers should check for empty first
 * if that matters. This is historical ircu behavior preserved in nefarious. */
static void test_is_timestamp(void **state)
{
    (void)state;

    /* Valid timestamps (all digits) */
    assert_true(is_timestamp("1234567890"));
    assert_true(is_timestamp("0"));
    assert_true(is_timestamp("999999999"));

    /* Empty string: ircu returns true (vacuously valid - no invalid chars) */
    assert_true(is_timestamp(""));

    /* Invalid timestamps */
    assert_false(is_timestamp("abc"));
    assert_false(is_timestamp("123abc"));
    assert_false(is_timestamp("-123"));
}


/* ========== valid_username ========== */

/* Test valid_username - checks if all chars are valid user ID chars.
 * Note: ircu implementation returns true for empty string because the loop
 * "for (c = name; *c; c++)" never executes, so it returns 1. This is vacuous
 * truth - callers should check for empty first if that matters.
 * Compare to valid_hostname() which explicitly rejects empty strings.
 * This is historical ircu behavior preserved in nefarious. */
static void test_valid_username(void **state)
{
    (void)state;

    /* Valid usernames */
    assert_true(valid_username("user"));
    assert_true(valid_username("user123"));
    assert_true(valid_username("a"));

    /* Empty string: ircu returns true (vacuously valid - no invalid chars) */
    assert_true(valid_username(""));

    /* Invalid usernames */
    assert_false(valid_username("user name"));  /* No spaces */
}


/* ========== valid_hostname ========== */

static void test_valid_hostname(void **state)
{
    (void)state;

    /* Valid hostnames */
    assert_true(valid_hostname("example.com"));
    assert_true(valid_hostname("irc.example.org"));
    assert_true(valid_hostname("host-name.domain.tld"));
    assert_true(valid_hostname("localhost"));

    /* Invalid hostnames */
    assert_false(valid_hostname(""));
    assert_false(valid_hostname("host name.com"));  /* No spaces */
}



/* PR #109 + follow-up: Spoofhost block validation.  The user part takes
 * IsUserChar (alphanumerics, Latin-1 letters and .-_^'`~ -- so the
 * no-ident '~' prefix is fine); it is bounded by USERLEN and the host part
 * by HOSTLEN because both are strlcpy'd into sethost[HOSTLEN + USERLEN + 2]
 * downstream; an IPv6 literal is not a host. */
static void test_valid_spoofhost(void **state)
{
    char longuser[USERLEN + 2 + 16];
    char longhost[HOSTLEN + 2 + 16];
    (void)state;

    assert_true(valid_spoofhost("example.com", 0));
    assert_true(valid_spoofhost("user@example.com", 0));
    assert_true(valid_spoofhost("~user@example.com", 0));
    assert_true(valid_spoofhost("*", 1));
    assert_true(valid_spoofhost("us?r@*.example.com", 1));

    assert_false(valid_spoofhost("", 0));
    assert_false(valid_spoofhost("@example.com", 0));
    assert_false(valid_spoofhost("user@", 0));
    assert_false(valid_spoofhost(":evil@example.com", 0));
    assert_false(valid_spoofhost("us er@example.com", 0));
    assert_true(valid_spoofhost("u.s-e_r@example.com", 0));
    assert_false(valid_spoofhost(".example.com", 0));
    assert_false(valid_spoofhost("example.com.", 0));
    assert_false(valid_spoofhost("2001:db8::1", 0));          /* IPv6 literal */
    assert_false(valid_spoofhost("*", 0));                    /* wildcard needs ismask */

    memset(longuser, 'a', sizeof(longuser) - 1);
    longuser[sizeof(longuser) - 1] = '\0';
    {
        char buf[128];
        snprintf(buf, sizeof(buf), "%.*s@example.com", USERLEN + 1, longuser);
        assert_false(valid_spoofhost(buf, 0));
        snprintf(buf, sizeof(buf), "%.*s@example.com", USERLEN, longuser);
        assert_true(valid_spoofhost(buf, 0));
    }
    memset(longhost, 'h', sizeof(longhost) - 1);
    longhost[sizeof(longhost) - 1] = '\0';
    {
        char buf[160];
        snprintf(buf, sizeof(buf), "%.*s", HOSTLEN + 1, longhost);
        assert_false(valid_spoofhost(buf, 0));
        snprintf(buf, sizeof(buf), "%.*s", HOSTLEN, longhost);
        assert_true(valid_spoofhost(buf, 0));
    }
}

/* ========== Character classification string functions ========== */
/* NOTE: strIsDigit/strIsAlpha/strIsAlnum tests removed because strChattr()
 * is conditionally compiled with FORCEINLINE and difficult to link in tests.
 * The underlying character classification is tested in ircd_chattr_cmocka.c */


/* ========== str_appendf ========== */

static void test_str_appendf_basic(void **state)
{
    (void)state;
    char buf[16];
    size_t pos = 0;
    buf[0] = '\0';
    assert_int_equal(str_appendf(buf, sizeof(buf), &pos, "%s", "ab"), 2);
    assert_int_equal(str_appendf(buf, sizeof(buf), &pos, "%d", 34), 2);
    assert_string_equal(buf, "ab34");
    assert_int_equal((int)pos, 4);
}

static void test_str_appendf_clamps_at_buffer_end(void **state)
{
    (void)state;
    char buf[8];              /* 7 usable + NUL */
    size_t pos = 0;
    buf[0] = '\0';
    /* would-be 11 chars, but only 7 fit; pos must clamp to 7, not 11 */
    str_appendf(buf, sizeof(buf), &pos, "%s", "hello world");
    assert_true(pos <= sizeof(buf) - 1);
    assert_int_equal(buf[sizeof(buf) - 1], '\0');
    /* a further append must be a safe no-op, never writing past the buffer */
    assert_int_equal(str_appendf(buf, sizeof(buf), &pos, "%s", "XYZ"), 0);
    assert_true(pos <= sizeof(buf) - 1);
}

static void test_str_appendf_noop_when_pos_at_end(void **state)
{
    (void)state;
    char buf[4] = "abc";
    size_t pos = 3;
    assert_int_equal(str_appendf(buf, sizeof(buf), &pos, "z"), 0);
    assert_string_equal(buf, "abc");
    assert_int_equal((int)pos, 3);
}

static void test_str_appendf_guard_pos_at_or_past_buflen(void **state)
{
    (void)state;
    char buf[8] = "abcdefg";        /* full: 7 chars + NUL */
    size_t pos = sizeof(buf);       /* pos == buflen: initial guard must no-op */
    assert_int_equal(str_appendf(buf, sizeof(buf), &pos, "X"), 0);
    assert_int_equal((int)pos, (int)sizeof(buf));
    assert_string_equal(buf, "abcdefg");

    pos = sizeof(buf) + 5;          /* pos > buflen: still a safe no-op */
    assert_int_equal(str_appendf(buf, sizeof(buf), &pos, "X"), 0);
    assert_string_equal(buf, "abcdefg");
}


/* ========== csv_contains_token ========== */

static void test_csv_contains_token_empty_denies(void **state)
{
    (void)state;
    assert_int_equal(csv_contains_token(NULL, "svc"), 0);
    assert_int_equal(csv_contains_token("", "svc"), 0);
}

static void test_csv_contains_token_match_and_case(void **state)
{
    (void)state;
    assert_int_equal(csv_contains_token("bnc,svc,relay", "svc"), 1);
    assert_int_equal(csv_contains_token("bnc,svc,relay", "SVC"), 1); /* ci */
    assert_int_equal(csv_contains_token("bnc svc relay", "relay"), 1); /* space-sep */
    assert_int_equal(csv_contains_token("bnc,svc", "mallory"), 0);
    assert_int_equal(csv_contains_token("bnc,svc", "sv"), 0);       /* no prefix match */
}


/* ========== ircd_clienttagdeny_match ========== */
/* The IRCv3 message-tags spec writes CLIENTTAGDENY entries WITHOUT
 * the client-only `+` prefix (e.g. "*,-draft/react"); the fork's
 * matcher (pre-fix: is_client_tag_denied() in ircd.c) required a
 * literal leading '+' on positive entries.  These pin the normalised
 * behaviour: spec form and `+`-form entries are equivalent, both as
 * positive denials and as negations. */

#define CTD_MATCH(list, tag) \
  ircd_clienttagdeny_match((list), (tag), strlen(tag))

static void test_ctd_spec_form_denies(void **state)
{
    (void)state;
    assert_int_equal(CTD_MATCH("draft/language", "+draft/language"), 1);
    assert_int_equal(CTD_MATCH("draft/language", "+draft/react"), 0);
}

static void test_ctd_plus_form_denies_same(void **state)
{
    (void)state;
    assert_int_equal(CTD_MATCH("+draft/language", "+draft/language"), 1);
    assert_int_equal(CTD_MATCH("+draft/language", "+draft/react"), 0);
}

static void test_ctd_star_denies_all(void **state)
{
    (void)state;
    assert_int_equal(CTD_MATCH("*", "+draft/language"), 1);
    assert_int_equal(CTD_MATCH("*", "+anything/at-all"), 1);
}

static void test_ctd_star_with_negation_exempts_one(void **state)
{
    (void)state;
    assert_int_equal(CTD_MATCH("*,-draft/react", "+draft/react"), 0);
    assert_int_equal(CTD_MATCH("*,-draft/react", "+draft/language"), 1);
}

static void test_ctd_negated_plus_form_equivalent(void **state)
{
    (void)state;
    assert_int_equal(CTD_MATCH("-+draft/react", "+draft/react"), 0);
    assert_int_equal(CTD_MATCH("-draft/react", "+draft/react"), 0);
    /* Without a deny-all, a bare negation entry denies nothing else. */
    assert_int_equal(CTD_MATCH("-+draft/react", "+draft/language"), 0);
}

static void test_ctd_prefix_wildcard_positive(void **state)
{
    (void)state;
    assert_int_equal(CTD_MATCH("draft/*", "+draft/x"), 1);
    assert_int_equal(CTD_MATCH("draft/*", "+drafty"), 0);
    /* Bare prefix with nothing past the slash does not match -- the
     * same "longer than the prefix" rule as negation (unified; see
     * the hotfix report for the pre-fix positive/negative asymmetry). */
    assert_int_equal(CTD_MATCH("draft/*", "+draft/"), 0);
}

static void test_ctd_prefix_wildcard_negated_exempts_subtree(void **state)
{
    (void)state;
    assert_int_equal(CTD_MATCH("*,-draft/*", "+draft/language"), 0);
    assert_int_equal(CTD_MATCH("*,-draft/*", "+draft/react"), 0);
    assert_int_equal(CTD_MATCH("*,-draft/*", "+other/tag"), 1);
}

static void test_ctd_exemption_wins_over_denial(void **state)
{
    (void)state;
    assert_int_equal(CTD_MATCH("draft/language,-draft/language", "+draft/language"), 0);
    assert_int_equal(CTD_MATCH("+draft/language,-draft/language", "+draft/language"), 0);
}

static void test_ctd_spaces_and_empty_entries_ignored(void **state)
{
    (void)state;
    assert_int_equal(CTD_MATCH(" draft/language ,, -draft/react ", "+draft/language"), 1);
    assert_int_equal(CTD_MATCH(" draft/language ,, -draft/react ", "+draft/react"), 0);
}

static void test_ctd_tag_without_plus_never_denied(void **state)
{
    (void)state;
    assert_int_equal(ircd_clienttagdeny_match("*", "draft/language", strlen("draft/language")), 0);
    assert_int_equal(ircd_clienttagdeny_match("*", "", 0), 0);
}

static void test_ctd_empty_or_null_list_denies_nothing(void **state)
{
    (void)state;
    assert_int_equal(CTD_MATCH("", "+draft/language"), 0);
    assert_int_equal(ircd_clienttagdeny_match(NULL, "+draft/language", strlen("+draft/language")), 0);
}

static void test_ctd_value_bearing_tag_matches_by_name(void **state)
{
    (void)state;
    /* A client-only tag almost always carries a value
     * (draft/reply=<msgid>, draft/react=<emoji>); CLIENTTAGDENY
     * filters by tag KEY, not value -- the spec's own worked example
     * (-draft/react,-draft/reply in FEATURE_FLAGS_CONFIG.md) would be
     * silently inert otherwise, since those tags are never sent bare. */
    assert_int_equal(CTD_MATCH("draft/language", "+draft/language=x"), 1);
    assert_int_equal(CTD_MATCH("*,-draft/react", "+draft/react=\xf0\x9f\x91\x8d"), 0);
    assert_int_equal(CTD_MATCH("draft/*", "+draft/reply=12345"), 1);
    /* A longer NAME must not be mistaken for the entry plus a value:
     * "draft/x" must not match "+draft/xy" (no '=' boundary). */
    assert_int_equal(CTD_MATCH("draft/x", "+draft/xy"), 0);
}

static void test_ctd_plus_star_is_deny_all(void **state)
{
    /* Semantic RED pin (hotfix 6 fix round 1, LOW 4): the matcher must
     * treat a bare "+*" entry the same as "*" (deny-all), matching
     * what ircd_clienttagdeny_isupport() already normalises it to in
     * the 005.  Reproduces the OLD first-pass deny-all check (which
     * recognised only a literal "*", never "+*") inline, so a
     * regression that reintroduces that gap trips THIS test too, not
     * just the plain match() case below. */
    const char *tag = "+draft/x";
    size_t tag_len = strlen(tag);
    const char *deny_list = "+*";
    const char *p, *entry_start;
    size_t entry_len;
    int old_deny_all = 0;
    (void)state;

    p = deny_list;
    while (*p) {
      while (*p == ' ' || *p == ',')
        p++;
      if (!*p)
        break;
      entry_start = p;
      while (*p && *p != ',')
        p++;
      entry_len = p - entry_start;
      /* OLD rule: only a literal bare "*" set deny-all. */
      if (entry_len == 1 && entry_start[0] == '*')
        old_deny_all = 1;
    }
    (void)tag_len;
    assert_int_equal(old_deny_all, 0);               /* old matcher: missed it (the bug) */
    assert_int_equal(CTD_MATCH(deny_list, tag), 1);  /* new matcher: deny-all (fixed) */
}


/* ========== ircd_reserved_vendor_tag ========== */
/* Pre-fix, is_reserved_vendor_tag() (ircd.c) reserved the WHOLE
 * `+evilnet.github.io/` namespace from client tags.  User decision
 * 2026-11-09: Seance (an evilnet project) may use the rest of that
 * namespace for ordinary client-only tags (e.g.
 * `+evilnet.github.io/machine-translated`) -- only the specific
 * NAMES the server itself writes (sid, ssid, rsid, chathistory-gap)
 * stay reserved there.  `+afternet.org/` stays reserved whole
 * (legacy). */

#define RVT(tag) ircd_reserved_vendor_tag((tag), strlen(tag))

static void test_rvt_reserved_names_bare(void **state)
{
    (void)state;
    assert_int_equal(RVT("+evilnet.github.io/sid"), 1);
    assert_int_equal(RVT("+evilnet.github.io/ssid"), 1);
    assert_int_equal(RVT("+evilnet.github.io/rsid"), 1);
    assert_int_equal(RVT("+evilnet.github.io/chathistory-gap"), 1);
}

static void test_rvt_reserved_names_with_value(void **state)
{
    (void)state;
    assert_int_equal(RVT("+evilnet.github.io/sid=abc123"), 1);
    assert_int_equal(RVT("+evilnet.github.io/ssid=abc123"), 1);
    assert_int_equal(RVT("+evilnet.github.io/rsid=abc123"), 1);
    assert_int_equal(RVT("+evilnet.github.io/chathistory-gap=1"), 1);
}

static void test_rvt_afternet_namespace_reserved_whole(void **state)
{
    (void)state;
    assert_int_equal(RVT("+afternet.org/sid=abc"), 1);
    assert_int_equal(RVT("+afternet.org/anything"), 1);
    assert_int_equal(RVT("+afternet.org/machine-translated"), 1);
    assert_int_equal(RVT("+AfterNet.ORG/sid=abc"), 1); /* case-insensitive domain */
}

static void test_rvt_other_evilnet_names_pass_through(void **state)
{
    (void)state;
    /* The whole point of this hotfix: Seance's own tag must NOT be
     * reserved just for living under the evilnet.github.io host. */
    assert_int_equal(RVT("+evilnet.github.io/machine-translated"), 0);
    assert_int_equal(RVT("+evilnet.github.io/machine-translated=1"), 0);
}

static void test_rvt_name_boundary_not_a_byte_prefix(void **state)
{
    (void)state;
    /* "sid" must not match "sidecar" -- the pre-fix bug this hotfix
     * also fixes in m_chathistory.c's strip_internal_tags(), which
     * used the same kind of unanchored byte-prefix memcmp. */
    assert_int_equal(RVT("+evilnet.github.io/sidecar"), 0);
    assert_int_equal(RVT("+evilnet.github.io/sidecar=x"), 0);
}

static void test_rvt_evilnet_empty_name_not_reserved(void **state)
{
    (void)state;
    assert_int_equal(RVT("+evilnet.github.io/"), 0);
    assert_int_equal(RVT("+evilnet.github.io/="), 0);
}

static void test_rvt_unrelated_tag_not_reserved(void **state)
{
    (void)state;
    assert_int_equal(RVT("+draft/react"), 0);
    assert_int_equal(RVT("+draft/react=x"), 0);
    assert_int_equal(ircd_reserved_vendor_tag(NULL, 0), 0);
    assert_int_equal(RVT(""), 0);
}

static void test_rvt_lookalike_shorter_than_prefix(void **state)
{
    (void)state;
    assert_int_equal(RVT("+afternet.org"), 0);
    assert_int_equal(RVT("+evilnet.github.io"), 0);
}


/* ========== ircd_clienttagdeny_isupport ========== */
/* Fix round 1 (review of hotfix 6): the sanitiser that keeps the 005 in
 * spec form is now the single function BOTH set_isupport_clienttagdeny()
 * (ircd_features.c) and init_isupport() (s_user.c, run at boot and on
 * every REHASH) call -- init_isupport() used to re-add the raw feature
 * string, skipping the "+" normalisation on whatever value was current
 * at that point, config-set or still-SET (a REHASH resetting a SET-only
 * value back to its config/default is normal and by design; that part
 * was never the bug) (MEDIUM/HIGH 1).  These pin the sanitiser itself:
 * MEDIUM 2 (negation-wins dedup missing the comma-less tail entry),
 * LOW-MEDIUM 3 (space trimming), LOW 4 ("+*" -> "*").  Fix round 2 adds
 * item A (a negated bare "*" must not undo an earlier deny-all) and
 * item B (a long list must not disagree with itself, or overflow). */

#define ISUP(in) (ircd_clienttagdeny_isupport((in), isup_buf, sizeof(isup_buf)))

static char isup_buf[600];

static void test_isup_negation_wins_plain_entry_last(void **state)
{
    /* Semantic RED pin: the pre-fix dedup searched for "name," directly
     * in the output buffer, which the LAST entry never has (no trailing
     * comma) -- so when the plain form landed last, the negation never
     * won.  Reproduced here against a few of the exact inputs the
     * review's h.c harness flagged. */
    const char *old_result;
    (void)state;

    /* OLD behaviour (pre-fix set_isupport_clienttagdeny, reproduced
     * inline): "name," is searched for directly in `clean`, which the
     * tail entry (no trailing comma) never satisfies. */
    {
      static char old_clean[64];
      old_clean[0] = '\0';
      strcpy(old_clean, "x");   /* after processing "x" alone */
      /* Processing "-x" next: probe "x," is absent from "x" (no comma). */
      old_result = strstr(old_clean, "x,");
    }
    assert_null(old_result);                    /* old: missed it (the bug) */
    assert_string_equal(ISUP("x,-x"), "-x");     /* new: negation wins (fixed) */

    assert_string_equal(ISUP("a,x,-x"), "a,-x");
    assert_string_equal(ISUP("+x,-x"), "-x");    /* fork-form plain, tail */
    assert_string_equal(ISUP("x,-+x"), "-x");    /* fork-form negation, tail */
}

static void test_isup_negation_wins_plain_entry_not_last(void **state)
{
    /* Already worked pre-fix (plain entry NOT the comma-less tail);
     * pinned so the rewrite doesn't regress it. */
    (void)state;
    assert_string_equal(ISUP("-x,x"), "-x");
    assert_string_equal(ISUP("x,a,-x"), "-x,a");
}

static void test_isup_exact_duplicate_collapses(void **state)
{
    (void)state;
    assert_string_equal(ISUP("+x,x"), "x");
    assert_string_equal(ISUP("*,*"), "*");
}

static void test_isup_spaces_trimmed(void **state)
{
    /* RED at the pre-fix code: strtok_r split on ',' only, so a space
     * right after the comma (or before it) rode along into the 005
     * token verbatim, and a leading space on an entry blocked the '+'
     * strip (body[0] was ' ', not '+'). */
    (void)state;
    assert_string_equal(ISUP("*, -draft/react"), "*,-draft/react");
    assert_string_equal(ISUP(" +draft/x"), "draft/x");
    assert_string_equal(ISUP("draft/x ,-draft/x"), "-draft/x");
    assert_string_equal(ISUP("  "), "");
    assert_string_equal(ISUP("*,,-draft/react, ,-draft/reply  ,"), "*,-draft/react,-draft/reply");
}

static void test_isup_plus_star_normalises_to_star(void **state)
{
    (void)state;
    assert_string_equal(ISUP("+*"), "*");
}

static void test_isup_negated_star_never_undoes_deny_all(void **state)
{
    /* Fix round 2, item A: a negated bare "*" ("-*", "-+*") used to
     * fall into the ordinary per-tag dedup path, where it rewrote an
     * earlier plain "*" into "-*" -- a spec client reads that as
     * "nothing is denied", while ircd_clienttagdeny_match() (where
     * the same negated-"*" entry is equally inert, see
     * test_ctd_negated_plus_form_equivalent-style cases) still denies
     * everything.  "*,-*" must keep advertising plain "*". */
    (void)state;
    assert_string_equal(ISUP("*,-*"), "*");
    assert_string_equal(ISUP("+*,-+*"), "*");
    assert_string_equal(ISUP("*,-+*"), "*");
    /* A lone negated "*" with no preceding deny-all has nothing to
     * undo either way. */
    assert_string_equal(ISUP("-*"), "");
    assert_string_equal(ISUP("-+*"), "");
    /* A NAMED wildcard ("draft/" + "*") is not the bare deny-all case
     * and keeps negating normally. */
    assert_string_equal(ISUP("draft/*,-draft/*"), "-draft/*");
}

static void test_isup_entries_that_vanish(void **state)
{
    (void)state;
    assert_string_equal(ISUP("-"), "");
    assert_string_equal(ISUP("+"), "");
    assert_string_equal(ISUP("-+"), "");
    assert_string_equal(ISUP(",,,"), "");
}

static void test_isup_empty_or_null_clears(void **state)
{
    (void)state;
    assert_string_equal(ISUP(""), "");
    isup_buf[0] = 'X';   /* poison first, confirm NULL still clears it */
    ircd_clienttagdeny_isupport(NULL, isup_buf, sizeof(isup_buf));
    assert_string_equal(isup_buf, "");
}

static void test_isup_zero_outsz_is_a_safe_noop(void **state)
{
    char tiny[1] = { 'X' };
    (void)state;
    ircd_clienttagdeny_isupport("draft/x", tiny, 0);
    assert_int_equal(tiny[0], 'X');   /* untouched, not written out of bounds */
}

static void test_isup_negation_reaches_past_an_overflowed_entry(void **state)
{
    /* Fix round 2, item B: a bare `break` on the first entry that
     * didn't fit in `out` used to abandon every entry still left in
     * the input, so a negation placed later in a long list never got
     * applied even though it only needed to insert one '-' into
     * content already there.  80 short "draft/tagNN" entries (~958
     * bytes) plus two negations overflow a BUFSIZE(512) output well
     * before the list ends; "-draft/tag01" negates an entry added
     * near the very start (long before the overflow point), so it
     * must still take effect. */
    char big[2048];
    char out[BUFSIZE];
    size_t n = 0;
    int i;
    (void)state;

    for (i = 0; i < 80; i++)
      n += (size_t)sprintf(big + n, "%sdraft/tag%02d", i ? "," : "", i);
    sprintf(big + n, ",-draft/tag01,-draft/tag79");

    ircd_clienttagdeny_isupport(big, out, sizeof(out));
    assert_true(strlen(out) < sizeof(out));             /* no overflow */
    assert_non_null(strstr(out, "-draft/tag01"));        /* reached, negated */
    assert_null(strstr(out, ",draft/tag01,"));           /* not ALSO plain */
}

static void test_isup_no_room_to_negate_deletes_the_plain_entry(void **state)
{
    /* Fix round 2, item B: when there's no room left to insert the
     * leading '-' for a negation whose plain form is already present,
     * the entry must be deleted outright -- advertising the
     * unnegated plain form would claim the opposite polarity from
     * what the operator asked for. outsz=34 leaves exactly one byte
     * too few for the '-' once all three plain entries are in. */
    char small[34];
    (void)state;
    ircd_clienttagdeny_isupport("aaaaaaaaaa,bbbbbbbbbb,cccccccccc,-aaaaaaaaaa", small, sizeof(small));
    assert_string_equal(small, "bbbbbbbbbb,cccccccccc");
    /* One byte more and there IS room: insert, not delete. */
    {
      char room[35];
      ircd_clienttagdeny_isupport("aaaaaaaaaa,bbbbbbbbbb,cccccccccc,-aaaaaaaaaa", room, sizeof(room));
      assert_string_equal(room, "-aaaaaaaaaa,bbbbbbbbbb,cccccccccc");
    }
}

static void test_isup_outsz_larger_than_bufsize_is_capped(void **state)
{
    /* Fix round 2, item B: outsz is capped at BUFSIZE so the internal
     * haystack scratch buffer (sized off BUFSIZE) can never truncate
     * `out`'s accumulated content mid-dedup, even if a caller passed
     * a bigger buffer than either real caller ever does.  A single
     * entry longer than BUFSIZE still can't be advertised, but
     * doesn't corrupt anything either. */
    char big_out[1024];
    char value[1000];
    (void)state;
    memset(value, 'q', sizeof(value) - 1);
    value[sizeof(value) - 1] = '\0';
    ircd_clienttagdeny_isupport(value, big_out, sizeof(big_out));
    assert_string_equal(big_out, "");
    assert_true(strlen(big_out) < BUFSIZE);
}


/* ========== ircd_strip_reserved_vendor_tags ========== */
/* Hardening fold (review of hotfix 6): the same filter
 * m_chathistory.c's strip_internal_tags() uses on the way OUT (hiding
 * the server's own markers from chathistory playback) now also runs
 * in ircd_relay.c's store_private_history() on the way IN, as defence
 * in depth against a forged reserved tag arriving via another
 * server's S2S ',C'. */

static void test_strip_rvt_drops_reserved_keeps_others(void **state)
{
    char out[256];
    (void)state;
    ircd_strip_reserved_vendor_tags(
      "+evilnet.github.io/sid=S;+evilnet.github.io/ssid=A;+evilnet.github.io/rsid=B;"
      "+draft/reply=x;+evilnet.github.io/machine-translated=1",
      out, sizeof(out));
    assert_string_equal(out, "+draft/reply=x;+evilnet.github.io/machine-translated=1");
}

static void test_strip_rvt_afternet_whole_namespace(void **state)
{
    char out[64];
    (void)state;
    ircd_strip_reserved_vendor_tags("+afternet.org/sid=S;+draft/react=y", out, sizeof(out));
    assert_string_equal(out, "+draft/react=y");
}

static void test_strip_rvt_sidecar_not_mistaken_for_sid(void **state)
{
    char out[64];
    (void)state;
    ircd_strip_reserved_vendor_tags("+evilnet.github.io/sidecar=1;+evilnet.github.io/rsid", out, sizeof(out));
    assert_string_equal(out, "+evilnet.github.io/sidecar=1");
}

static void test_strip_rvt_empty_segments_and_null(void **state)
{
    char out[64];
    (void)state;
    ircd_strip_reserved_vendor_tags(";;+evilnet.github.io/sid=S;;", out, sizeof(out));
    assert_string_equal(out, "");
    ircd_strip_reserved_vendor_tags(NULL, out, sizeof(out));
    assert_string_equal(out, "");
}


/* --- ircd_json_escape --- */

static void test_json_escape_passthrough(void **state)
{
  char buf[64];
  (void)state;
  assert_string_equal(ircd_json_escape(buf, sizeof(buf), "plain text"),
                      "plain text");
  assert_string_equal(ircd_json_escape(buf, sizeof(buf), NULL), "");
}

static void test_json_escape_specials(void **state)
{
  char buf[64];
  (void)state;
  assert_string_equal(ircd_json_escape(buf, sizeof(buf), "a\"b\\c"),
                      "a\\\"b\\\\c");
  assert_string_equal(ircd_json_escape(buf, sizeof(buf), "x\ny"),
                      "x\\u000ay");
}

static void test_json_escape_truncates_cleanly(void **state)
{
  char buf[4];
  (void)state;
  /* 2-byte escape does not fit in the 1 remaining slot: clean stop. */
  assert_string_equal(ircd_json_escape(buf, sizeof(buf), "ab\"cd"), "ab");
}

/* --- ircd_utf8_needle_init / ircd_utf8_needle_find --- */

/** The matcher as SEARCH runs it: the needle folded once, then the text. */
static const char *casestr(const char *hay, const char *needle)
{
  static struct Utf8Needle nd;

  assert_int_equal(ircd_utf8_needle_init(&nd, needle), 0);
  return ircd_utf8_needle_find(&nd, hay);
}

static void assert_finds(const char *hay, const char *needle)
{
  assert_non_null(casestr(hay, needle));
}

static void assert_misses(const char *hay, const char *needle)
{
  assert_null(casestr(hay, needle));
}

static void test_utf8_strcasestr_folds_scripts(void **state)
{
  (void)state;
  assert_finds("HELLO there", "hello");
  assert_finds("\xD0\x9F\xD1\x80\xD0\xB8\xD0\xB2\xD0\xB5\xD1\x82 world",   /* Privet */
               "\xD0\xBF\xD1\x80\xD0\xB8\xD0\xB2\xD0\xB5\xD1\x82");
  assert_finds("\xC3\x9C" "BER alles", "\xC3\xBC" "ber");                 /* Latin-1 */
  assert_finds("\xC5\x81" "odz", "\xC5\x82" "odz");                       /* Ext-A */
  assert_finds("\xC6\xA0" "n", "\xC6\xA1" "n");                          /* Vietnamese, Ext-B */
  assert_finds("\xE1\xBA\xA0" "n", "\xE1\xBA\xA1" "n");                  /* Vietnamese, Additional */
  assert_finds("\xCE\xA3", "\xCF\x83");                                  /* Greek sigma */
  assert_finds("\xCF\x82", "\xCF\x83");                                  /* final sigma */
  assert_finds("\xD4\xB1", "\xD5\xA1");                                  /* Armenian */
  assert_finds("\xC5\xB8", "\xC3\xBF");                                  /* Y diaeresis */
  assert_finds("\xD0\x81", "\xD1\x91");                                  /* Cyrillic Io, +80 */
  assert_finds("\xD0\x8F", "\xD1\x9F");                                  /* Cyrillic Dzhe, +80 */
  assert_finds("\xCE\x86", "\xCE\xAC");                                  /* Greek alpha tonos, +38 */
  assert_finds("\xCE\x88", "\xCE\xAD");                                  /* Greek epsilon tonos, +37 */
  assert_finds("\xCE\x8C", "\xCF\x8C");                                  /* Greek omicron tonos, +64 */
  assert_finds("\xCE\x8E", "\xCF\x8D");                                  /* Greek upsilon tonos, +63 */
  assert_finds("\xD3\x80", "\xD3\x8F");                                  /* Cyrillic palochka, +15 */
  assert_finds("AAAB", "aab");                                           /* ASCII first unit retried */
  assert_finds("\xD0\x9F x", "X");                                       /* ASCII after a sequence */
  assert_misses("\xD0\x9F", "\x9F" "x");
  assert_misses("CAF\xC9", "caf\xE9");                                    /* raw Latin-1 stays exact */
}

static void test_utf8_strcasestr_ignores_what_does_not_fold(void **state)
{
  (void)state;
  assert_finds("\xE4\xBD\xA0\xE5\xA5\xBD", "\xE5\xA5\xBD");              /* CJK */
  assert_misses("\xC3\x97", "\xC3\xB7");                                /* times, divide */
  assert_misses("\xC4\xB0", "i");                                        /* dotted I stays */
}

static void test_utf8_strcasestr_no_false_hits_from_bytes(void **state)
{
  (void)state;
  /* A byte table folded U+041F's lead D0 onto the emoji lead F0. */
  assert_misses("\xF0\x9F\x98\x80", "\xD0\x9F");
  /* And C3 A3 onto E3 A3 80. */
  assert_misses("\xE3\xA3\x80", "\xC3\xA3");
}

/* Every byte from 0x80 to 0xFF ahead of an ASCII needle: the byte scan
 * reads each one through ToLower, whose table is indexed from CHAR_MIN
 * (run under -fsanitize=address, a cast to unsigned char reads past it). */
static void test_utf8_strcasestr_ascii_needle_high_bytes(void **state)
{
  char hay[128 + 3];
  int i;

  (void)state;
  for (i = 0; i < 128; i++)
    hay[i] = (char)(0x80 + i);
  memcpy(hay + 128, "Xy", 3);
  assert_ptr_equal(hay + 128, casestr(hay, "xY"));
  assert_ptr_equal(hay + 128, casestr(hay, "X"));
  assert_null(casestr(hay, "z"));
  /* No high byte folds onto an ASCII one. */
  hay[128] = '\0';
  for (i = 1; i < 128; i++) {
    char needle[2] = { (char)i, '\0' };
    assert_null(casestr(hay, needle));
  }
}

/* The scan the matcher replaced (#161), kept here as the reference: it
 * tried the needle again at every start, so a text of "aaaa..." against
 * "aaa...az" cost the text's length times the needle's.  The new one must
 * find exactly what this found, at the same place. */
static const struct { unsigned short lo, hi; short delta; } ref_fold_ranges[] = {
  { 0x00C0, 0x00D6, 32 }, { 0x00D8, 0x00DE, 32 },
  { 0x0100, 0x012F, 0 }, { 0x0132, 0x0137, 0 }, { 0x0139, 0x0148, 0 },
  { 0x014A, 0x0177, 0 }, { 0x0178, 0x0178, -121 }, { 0x0179, 0x017E, 0 },
  { 0x01A0, 0x01A5, 0 }, { 0x01AF, 0x01B0, 0 }, { 0x01CD, 0x01DC, 0 },
  { 0x01DE, 0x01EF, 0 }, { 0x01F8, 0x021F, 0 }, { 0x0222, 0x0233, 0 },
  { 0x0386, 0x0386, 38 }, { 0x0388, 0x038A, 37 }, { 0x038C, 0x038C, 64 },
  { 0x038E, 0x038F, 63 }, { 0x0391, 0x03A1, 32 }, { 0x03A3, 0x03AB, 32 },
  { 0x03C2, 0x03C2, 1 },
  { 0x0400, 0x040F, 80 }, { 0x0410, 0x042F, 32 }, { 0x0460, 0x0481, 0 },
  { 0x048A, 0x04BF, 0 }, { 0x04C0, 0x04C0, 15 }, { 0x04C1, 0x04CE, 0 },
  { 0x04D0, 0x052F, 0 },
  { 0x0531, 0x0556, 48 },
  { 0x1E00, 0x1E95, 0 }, { 0x1EA0, 0x1EFF, 0 },
};

static unsigned int ref_fold(unsigned int cp)
{
  size_t lo = 0, hi = sizeof(ref_fold_ranges) / sizeof(ref_fold_ranges[0]);

  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2;

    if (cp < ref_fold_ranges[mid].lo)
      hi = mid;
    else if (cp > ref_fold_ranges[mid].hi)
      lo = mid + 1;
    else if (ref_fold_ranges[mid].delta)
      return cp + ref_fold_ranges[mid].delta;
    else
      return ((cp - ref_fold_ranges[mid].lo) & 1) ? cp : cp + 1;
  }
  return cp;
}

#define REF_CONT(c) (((unsigned char)(c) & 0xC0) == 0x80)

static unsigned int ref_fold_next(const char **s)
{
  const unsigned char *p = (const unsigned char *)*s;

  if (p[0] < 0x80) {
    *s += 1;
    return (unsigned char)ToLower(p[0]);
  }
  if (p[0] >= 0xC2 && p[0] <= 0xDF && REF_CONT(p[1])) {
    *s += 2;
    return ref_fold(((p[0] & 0x1Fu) << 6) | (p[1] & 0x3Fu));
  }
  if (p[0] == 0xE1 && REF_CONT(p[1]) && REF_CONT(p[2])) {
    *s += 3;
    return ref_fold(0x1000u | ((p[1] & 0x3Fu) << 6) | (p[2] & 0x3Fu));
  }
  *s += 1;
  return 0x110000u | p[0];
}

static int ref_prefix(const char *h, const char *n)
{
  while (*n) {
    if (!*h || ref_fold_next(&h) != ref_fold_next(&n))
      return 0;
  }
  return 1;
}

static const char *ref_strcasestr(const char *hay, const char *needle)
{
  const char *rest = needle;
  unsigned int first;

  if (!*needle)
    return hay;
  first = ref_fold_next(&rest);
  if (first < 0x80) {
    for (; *hay; hay++)
      if ((unsigned char)ToLower(*hay) == first && ref_prefix(hay + 1, rest))
        return hay;
    return NULL;
  }
  while (*hay) {
    const char *start = hay;

    if (ref_fold_next(&hay) == first && ref_prefix(hay, rest))
      return start;
  }
  return NULL;
}

/** Pieces the texts are made of: ASCII the casemapping folds, sequences
 * that fold, ones that do not, and cut or stray bytes. */
static const char *const pieces[] = {
  "a", "A", "b", "z", "[", "{", "~", "^",
  "\xC3\x89", "\xC3\xA9", "\xC3", "\xA9", "\xCF\x82", "\xCF\x83", "\xCE\xA3",
  "\xD0\x9F", "\xD0\xBF", "\xE1\xBA\xA0", "\xE1\xBA\xA1", "\xE1", "\xE1\xBA",
  "\xE4\xBD\xA0", "\xF0\x9F\x98\x80", "\xFF", "\xC4\xB0", "i",
};

static unsigned long lcg = 12345;
static unsigned int rnd(unsigned int n)
{
  lcg = lcg * 6364136223846793005UL + 1442695040888963407UL;
  return (unsigned int)((lcg >> 33) % n);
}

static void random_text(char *buf, size_t size, unsigned int pieces_max,
                        unsigned int alphabet)
{
  unsigned int n = rnd(pieces_max + 1), i;
  size_t len = 0;

  buf[0] = '\0';
  for (i = 0; i < n; i++) {
    const char *p = pieces[rnd(alphabet)];
    size_t l = strlen(p);

    if (len + l + 1 > size)
      break;
    memcpy(buf + len, p, l + 1);
    len += l;
  }
}

static void test_utf8_needle_finds_what_the_old_scan_found(void **state)
{
  const unsigned int all = sizeof(pieces) / sizeof(pieces[0]);
  char hay[256], needle[64];
  int i;

  (void)state;
  for (i = 0; i < 200000; i++) {
    const char *want, *got;

    random_text(hay, sizeof(hay), 40, i & 1 ? all : 6);
    if (i % 3 == 0 && hay[0]) {
      /* a slice of the text itself, cut at any byte */
      size_t len = strlen(hay), at = rnd((unsigned int)len), n = 1 + rnd(8);

      if (n > len - at)
        n = len - at;
      memcpy(needle, hay + at, n);
      needle[n] = '\0';
    } else
      random_text(needle, sizeof(needle), 4, i & 2 ? all : 6);
    want = ref_strcasestr(hay, needle);
    got = casestr(hay, needle);
    if (want != got)
      fail_msg("text \"%s\" needle \"%s\": the old scan says %ld, the new %ld",
               hay, needle, want ? (long)(want - hay) : -1L,
               got ? (long)(got - hay) : -1L);
  }
}

/** CPU milliseconds for @a reps searches of @a needle in @a hay. */
static double find_ms(const char *hay, const char *needle, int reps)
{
  clock_t t0 = clock();
  int i;

  for (i = 0; i < reps; i++)
    assert_null(casestr(hay, needle));
  return (double)(clock() - t0) * 1000.0 / CLOCKS_PER_SEC;
}

/* #161: the work is proportional to the text, whatever the needle.  The
 * worst needle for a scan that starts over at every position -- the text
 * repeated, then one unit that is not there -- must cost about what a
 * needle whose first unit never matches costs, not its length times that.
 * Measured as a ratio, so a slow machine or a sanitizer moves both. */
static void test_utf8_needle_find_is_linear(void **state)
{
  enum { TEXT = 64 * 1024, NEEDLE = 375 };
  char *hay = malloc(TEXT + 1);
  char worst[NEEDLE + 1], plain[NEEDLE + 2];
  double t_plain, t_worst;
  int reps = 1;

  (void)state;
  assert_non_null(hay);
  memset(hay, 'a', TEXT);
  hay[TEXT] = '\0';
  memset(worst, 'A', NEEDLE - 1);
  strcpy(worst + NEEDLE - 1, "z");
  /* A first unit the text never holds, a sequence so no byte scan helps. */
  memcpy(plain, "\xC3\xA9", 2);
  memset(plain + 2, 'a', NEEDLE - 2);
  strcpy(plain + NEEDLE - 1, "z");

  /* Enough repetitions for the clock to see the easy case. */
  while ((t_plain = find_ms(hay, plain, reps)) < 5.0 && reps < (1 << 20))
    reps *= 2;
  t_worst = find_ms(hay, worst, reps);
  free(hay);
  if (t_worst > 20.0 * t_plain)
    fail_msg("worst needle %.1f ms against %.1f ms for the plain one (%d runs): "
             "the cost grows with the needle", t_worst, t_plain, reps);
}

/* A needle longer than the matcher holds is refused, not cut. */
static void test_utf8_needle_too_long(void **state)
{
  static struct Utf8Needle nd;
  char needle[IRCD_UTF8_NEEDLE_MAX + 2];

  (void)state;
  memset(needle, 'x', IRCD_UTF8_NEEDLE_MAX);
  needle[IRCD_UTF8_NEEDLE_MAX] = '\0';
  assert_int_equal(ircd_utf8_needle_init(&nd, needle), 0);
  needle[IRCD_UTF8_NEEDLE_MAX] = 'x';
  needle[IRCD_UTF8_NEEDLE_MAX + 1] = '\0';
  assert_int_equal(ircd_utf8_needle_init(&nd, needle), -1);
}

static void test_utf8_strcasestr_edges(void **state)
{
  const char *hay = "ab\xD0\xBF";

  (void)state;
  assert_ptr_equal(hay, casestr(hay, ""));
  assert_ptr_equal(hay + 2, casestr(hay, "\xD0\x9F"));
  assert_null(casestr("", "a"));
  assert_misses("ab", "abc");                  /* needle outlasts the text */
  assert_misses("abd", "abc");                 /* mismatch on the last unit */
  /* Truncated and invalid sequences compare as bytes and stop at the NUL. */
  assert_misses("a\xD0", "\xD0\x9F");
  assert_misses("a\xE1\xBA", "\xE1\xBA\xA0");
  assert_finds("a\xD0", "\xD0");
  assert_misses("\xFE", "\xFF");
}

/* --- ircd_text_mentions --- */

static void test_mentions_basic_and_case(void **state)
{
  (void)state;
  assert_int_equal(1, ircd_text_mentions("hey rubin look", "rubin"));
  assert_int_equal(1, ircd_text_mentions("hey RUBIN look", "rubin"));
  assert_int_equal(1, ircd_text_mentions("rubin: ping", "Rubin"));
}

static void test_mentions_boundaries(void **state)
{
  (void)state;
  assert_int_equal(1, ircd_text_mentions("rubin", "rubin"));      /* whole text */
  assert_int_equal(1, ircd_text_mentions("(rubin)", "rubin"));    /* punct sides */
  assert_int_equal(1, ircd_text_mentions("cc rubin", "rubin"));   /* end of text */
}

static void test_mentions_substring_rejected(void **state)
{
  (void)state;
  assert_int_equal(0, ircd_text_mentions("rubinstein plays", "rubin"));
  assert_int_equal(0, ircd_text_mentions("subrubin here", "rubin"));
  assert_int_equal(0, ircd_text_mentions("rubin2 spoke", "rubin"));
}

static void test_mentions_null_safe(void **state)
{
  (void)state;
  assert_int_equal(0, ircd_text_mentions(NULL, "x"));
  assert_int_equal(0, ircd_text_mentions("text", NULL));
  assert_int_equal(0, ircd_text_mentions("text", ""));
}

/* --- ircd_tag_value_unescape --- */

static void test_tag_unescape_sequences(void **state)
{
  char buf[64];
  (void)state;
  strcpy(buf, "a\\:b\\sc\\\\d\\re\\nf");
  assert_string_equal(ircd_tag_value_unescape(buf), "a;b c\\d\re\nf");
}

static void test_tag_unescape_other_and_trailing(void **state)
{
  char buf[64];
  (void)state;
  /* An unknown escape is the character itself; a trailing \ is dropped. */
  strcpy(buf, "\\x\\");
  assert_string_equal(ircd_tag_value_unescape(buf), "x");
  strcpy(buf, "plain #chan");
  assert_string_equal(ircd_tag_value_unescape(buf), "plain #chan");
  strcpy(buf, "");
  assert_string_equal(ircd_tag_value_unescape(buf), "");
  assert_null(ircd_tag_value_unescape(NULL));
}

/* --- ircd_utf8_clamp --- */

static void test_utf8_clamp_fits_untouched(void **state)
{
  char buf[32] = "hello";
  (void)state;
  assert_int_equal(0, ircd_utf8_clamp(buf, 10));
  assert_string_equal(buf, "hello");
  assert_int_equal(0, ircd_utf8_clamp(buf, 5)); /* exact fit */
  assert_string_equal(buf, "hello");
}

static void test_utf8_clamp_ascii_cut(void **state)
{
  char buf[32] = "hello world";
  (void)state;
  assert_int_equal(1, ircd_utf8_clamp(buf, 5));
  assert_string_equal(buf, "hello");
}

static void test_utf8_clamp_multibyte_boundary(void **state)
{
  /* "aX" where X = 2-byte U+00E9 (0xC3 0xA9).  Cutting at 2 lands on
   * the continuation byte -> whole sequence dropped. */
  char buf[8] = "a\303\251";
  (void)state;
  assert_int_equal(1, ircd_utf8_clamp(buf, 2));
  assert_string_equal(buf, "a");
}

static void test_utf8_clamp_keeps_complete_sequence(void **state)
{
  /* Cutting exactly after the full 2-byte sequence keeps it. */
  char buf[8] = "a\303\251b";
  (void)state;
  assert_int_equal(1, ircd_utf8_clamp(buf, 3));
  assert_string_equal(buf, "a\303\251");
}

static void test_utf8_clamp_null_safe(void **state)
{
  (void)state;
  assert_int_equal(0, ircd_utf8_clamp(NULL, 5));
}

/* --- ircd_line_body_clamp --- */

static void test_line_body_clamp_tagged(void **state)
{
  /* "@Axx " (5-byte tag region) + 600 x 'a', clamped to a 510-byte body. */
  char line[700];
  (void)state;
  memcpy(line, "@Axx ", 5);
  memset(line + 5, 'a', 600);
  assert_int_equal(5 + 510, ircd_line_body_clamp(line, 605, 510));
}

static void test_line_body_clamp_untagged(void **state)
{
  /* No tag region: the whole line is the body. */
  char line[600];
  (void)state;
  memset(line, 'a', 600);
  assert_int_equal(510, ircd_line_body_clamp(line, 600, 510));
}

static void test_line_body_clamp_fits(void **state)
{
  /* "@A " (3-byte tag region) + a 510-byte body: already at the cap. */
  char line[513];
  (void)state;
  memcpy(line, "@A ", 3);
  memset(line + 3, 'a', 510);
  assert_int_equal(513, ircd_line_body_clamp(line, 513, 510));
}

static void test_line_body_clamp_utf8(void **state)
{
  /* "@A " + 300 x (2-byte) 'e-acute': clamped to a 509-byte body backs
   * off one byte to land on a lead byte, keeping 508 body bytes. */
  char line[603];
  int i;
  (void)state;
  memcpy(line, "@A ", 3);
  for (i = 0; i < 300; i++) {
    line[3 + 2 * i] = '\303';
    line[3 + 2 * i + 1] = '\251';
  }
  assert_int_equal(3 + 508, ircd_line_body_clamp(line, 603, 509));
}

static void test_line_body_clamp_tag_no_space(void **state)
{
  /* A tag region with no trailing space has no body to measure. */
  char line[701];
  (void)state;
  line[0] = '@';
  memset(line + 1, 'a', 700);
  assert_int_equal(701, ircd_line_body_clamp(line, 701, 510));
}

static void test_line_body_clamp_tagged_512_cap(void **state)
{
  /* Ruling P1: a tagged line's body cap is 512, not 510. */
  char line[700];
  (void)state;
  memcpy(line, "@Axx ", 5);
  memset(line + 5, 'a', 600);
  assert_int_equal(5 + 512, ircd_line_body_clamp(line, 605, 512));
}

static void test_line_body_clamp_latin1_run(void **state)
{
  /* Not UTF-8: a Latin-1 / cp1252 run of 0x80-0xBF bytes ("\260" is the
   * Latin-1 degree sign).  No lead byte within three bytes of the cut,
   * so the back-off must not walk into the run: the cut stays at 510. */
  char line[603];
  (void)state;
  memcpy(line, "@A ", 3);
  memset(line + 3, '\260', 600);
  assert_int_equal(3 + 510, ircd_line_body_clamp(line, 603, 510));
}

static void test_line_body_clamp_utf8_4byte(void **state)
{
  /* 150 x U+1F600 (F0 9F 98 80): a 511-byte cap lands on the third
   * continuation byte of the 128th character, so the back-off takes all
   * three bytes back to its lead byte and keeps 127 whole characters. */
  char line[600];
  int i;
  (void)state;
  for (i = 0; i < 150; i++)
    memcpy(line + 4 * i, "\360\237\230\200", 4);
  assert_int_equal(508, ircd_line_body_clamp(line, 600, 511));
}

static void test_line_body_clamp_stray_continuation(void **state)
{
  /* 'a' x 508, a complete U+00E9 (C3 A9), then a stray A9: the cut at 510
   * lands on the stray byte, whose lead's sequence is already complete
   * before the cut -- nothing is split, so the cut stays at 510. */
  char line[514];
  (void)state;
  memset(line, 'a', 508);
  memcpy(line + 508, "\303\251\251bbb", 6);
  assert_int_equal(510, ircd_line_body_clamp(line, 514, 510));
}

/* --- ircd_utf8_cut_len (the cut ircd_line_body_clamp and the relay's
 * origin cut share) --- */

static void test_utf8_cut_len_fits(void **state)
{
  (void)state;
  assert_int_equal(5, ircd_utf8_cut_len("hello", 5, 5));
  assert_int_equal(5, ircd_utf8_cut_len("hello", 5, 400));
  assert_int_equal(0, ircd_utf8_cut_len("", 0, 0));
  assert_int_equal(7, ircd_utf8_cut_len(NULL, 7, 3)); /* NULL: nothing to measure */
}

static void test_utf8_cut_len_ascii(void **state)
{
  char text[600];
  (void)state;
  memset(text, 'a', sizeof(text));
  assert_int_equal(480, ircd_utf8_cut_len(text, sizeof(text), 480));
  assert_int_equal(0, ircd_utf8_cut_len(text, sizeof(text), 0));
}

static void test_utf8_cut_len_3byte_offsets(void **state)
{
  /* 166 x U+20AC (E2 82 AC) = 498 bytes.  A cut at a multiple of 3 lands
   * on a lead byte and stays; one or two bytes past it falls back to the
   * lead, so no recipient ever gets a split euro sign. */
  char text[498];
  int i;
  (void)state;
  for (i = 0; i < 166; i++)
    memcpy(text + 3 * i, "\342\202\254", 3);
  assert_int_equal(480, ircd_utf8_cut_len(text, sizeof(text), 480)); /* +0 */
  assert_int_equal(480, ircd_utf8_cut_len(text, sizeof(text), 481)); /* +1 */
  assert_int_equal(480, ircd_utf8_cut_len(text, sizeof(text), 482)); /* +2 */
  assert_int_equal(483, ircd_utf8_cut_len(text, sizeof(text), 483)); /* next lead */
}

static void test_utf8_cut_len_leading_at_is_text(void **state)
{
  /* Unlike ircd_line_body_clamp(), a text that starts with '@' has no
   * tag region: "@everyone ..." is text from its first byte. */
  char text[600];
  (void)state;
  memset(text, 'a', sizeof(text));
  text[0] = '@';
  text[5] = ' ';
  assert_int_equal(100, ircd_utf8_cut_len(text, sizeof(text), 100));
  /* ...where the line clamp takes "@aaaa " as a tag region. */
  assert_int_equal(6 + 100, ircd_line_body_clamp(text, sizeof(text), 100));
}

static void test_utf8_cut_len_cp1252_agrees_with_clamp(void **state)
{
  /* cp1252 text (e-acute E9 + right quote 92, repeated) is not UTF-8,
   * but E9 reads as a 3-byte lead: a cut on the 92 after it backs off
   * one byte, a cut on an E9 stays.  Either way the origin cut and the
   * output backstop (ircd_line_body_clamp) give the same answer, so a
   * text the origin cut is never cut again further down. */
  char text[498];
  int i;
  (void)state;
  for (i = 0; i < 249; i++)
    memcpy(text + 2 * i, "\351\222", 2);
  assert_int_equal(480, ircd_utf8_cut_len(text, sizeof(text), 481));
  assert_int_equal(ircd_line_body_clamp(text, sizeof(text), 481),
                   ircd_utf8_cut_len(text, sizeof(text), 481));
  assert_int_equal(480, ircd_utf8_cut_len(text, sizeof(text), 480));
}

/* --- ircd_relay_text_room --- */

static void test_relay_text_room_typical(void **state)
{
  /* ":sender!u@127.0.0.1 PRIVMSG #t :" is 32 bytes: 478 left. */
  (void)state;
  assert_int_equal(510 - 32,
                   ircd_relay_text_room(strlen("sender!u@127.0.0.1"),
                                        strlen("PRIVMSG"), strlen("#t"), 510));
  /* NOTICE is a byte shorter than PRIVMSG, so its text gets a byte more. */
  assert_int_equal(510 - 31,
                   ircd_relay_text_room(strlen("sender!u@127.0.0.1"),
                                        strlen("NOTICE"), strlen("#t"), 510));
  /* A statusmsg target ("@#t") costs its prefix byte. */
  assert_int_equal(510 - 32,
                   ircd_relay_text_room(strlen("sender!u@127.0.0.1"),
                                        strlen("NOTICE"), strlen("@#t"), 510));
}

static void test_relay_text_room_longest_names(void **state)
{
  /* The longest source (NICKLEN + USERLEN + HOSTLEN and "!@") and the
   * longest channel (CHANNELLEN) still leave room: a PRIVMSG to a channel
   * or a nick always has text (181 bytes with 30/10/75/200). */
  size_t room;
  (void)state;
  room = ircd_relay_text_room(NICKLEN + 1 + USERLEN + 1 + HOSTLEN, 7,
                              CHANNELLEN, BUFSIZE - 2);
  assert_int_equal(BUFSIZE - 2 - (1 + NICKLEN + 1 + USERLEN + 1 + HOSTLEN
                                  + 1 + 7 + 1 + CHANNELLEN + 2), room);
  assert_true(room > 100);
}

/* --- ircd_relay_face_len --- */

static void test_face_len_host_or_realhost(void **state)
{
  (void)state;
  /* hidden (realhost NULL): the shown host only */
  assert_int_equal(strlen("n!u@cloak.example"),
                   ircd_relay_face_len("n", "u", "cloak.example", NULL));
  /* not hidden: the longer of host and realhost */
  assert_int_equal(strlen("n!u@a-much-longer.real.host"),
                   ircd_relay_face_len("n", "u", "short", "a-much-longer.real.host"));
  assert_int_equal(strlen("n!u@longer.shown.host"),
                   ircd_relay_face_len("n", "u", "longer.shown.host", "r"));
  /* the longest face */
  {
    char nick[NICKLEN + 1], user[USERLEN + 1], host[HOSTLEN + 1];
    memset(nick, 'n', NICKLEN); nick[NICKLEN] = '\0';
    memset(user, 'u', USERLEN); user[USERLEN] = '\0';
    memset(host, 'h', HOSTLEN); host[HOSTLEN] = '\0';
    assert_int_equal(NICKLEN + 1 + USERLEN + 1 + HOSTLEN,
                     ircd_relay_face_len(nick, user, host, NULL));
  }
}

/* --- ircd_bx_echo_text_room --- */

static void test_bx_echo_room_frames(void **state)
{
  /* "AB BX E ADAAB ABAAA P rcvr <14> :" is 43 bytes: 467 left (the BX E
   * the bed probe saw cut a 478-byte DM to 467 before this). */
  (void)state;
  assert_int_equal(510 - 43, ircd_bx_echo_text_room(4, 14, 0, 0, 510));
  /* the BX M first line: 27 + BX_M_ID_MAX + nick + msgid */
  assert_int_equal(510 - (27 + BX_M_ID_MAX + 4 + 14),
                   ircd_bx_echo_text_room(4, 14, 0, 1, 510));
  /* client tags ride the BX M first line: " @<ctags>" */
  assert_int_equal(510 - (27 + BX_M_ID_MAX + 4 + 14 + 2 + 20),
                   ircd_bx_echo_text_room(4, 14, 20, 1, 510));
  /* tags that eat the line leave 0, not a wrapped size_t */
  assert_int_equal(0, ircd_bx_echo_text_room(4, 14, 600, 1, 510));
}

static void test_bx_echo_room_binds_for_short_sources(void **state)
{
  /* The client form ":<S> PRIVMSG <N> :" is 12+S+N; BX E is 25+N+M.
   * With a 14-byte msgid the frame is the tighter one for S < 27. */
  size_t n = 4, m = 14, s;
  (void)state;
  for (s = 5; s < 60; s++) {
    size_t client = ircd_relay_text_room(s, 7, n, 510);
    size_t bx = ircd_bx_echo_text_room(n, m, 0, 0, 510);
    if (s < 27)
      assert_true(bx < client);
    else
      assert_true(bx >= client);
  }
}

/* --- ircd_split_len --- */

static void test_split_len_basic(void **state)
{
  char text[600];
  (void)state;
  memset(text, 'a', sizeof(text));
  assert_int_equal(600, ircd_split_len(text, 600, 600));   /* at the budget */
  assert_int_equal(599, ircd_split_len(text, 600, 599));   /* one over */
  assert_int_equal(600, ircd_split_len(text, 600, 0));     /* no room: no split */
  assert_int_equal(0, ircd_split_len(text, 0, 10));        /* empty */
}

static void test_split_len_utf8(void **state)
{
  char text[300];
  int i;
  (void)state;
  for (i = 0; i < 100; i++)
    memcpy(text + 3 * i, "\342\202\254", 3);
  assert_int_equal(99, ircd_split_len(text, 300, 100));   /* back to a lead */
  assert_int_equal(99, ircd_split_len(text, 300, 101));
  assert_int_equal(102, ircd_split_len(text, 300, 102));
  /* a room smaller than one character still progresses (byte-exact) */
  assert_int_equal(2, ircd_split_len(text, 300, 2));
}

static void test_split_len_colour_code(void **state)
{
  /* "...\00304,12coloured": a cut inside the code moves before the \003,
   * so the next part starts with the whole code. */
  char text[64];
  size_t at;
  (void)state;
  memset(text, 'x', sizeof(text));
  memcpy(text + 20, "\00304,12", 6);
  for (at = 21; at <= 25; at++)
    assert_int_equal(20, ircd_split_len(text, sizeof(text), at));
  assert_int_equal(26, ircd_split_len(text, sizeof(text), 26)); /* after it */
  assert_int_equal(20, ircd_split_len(text, sizeof(text), 20)); /* before it */
  /* a bare \003 (colour reset) is one byte: nothing to keep together */
  memcpy(text + 40, "\003x", 2);
  assert_int_equal(41, ircd_split_len(text, sizeof(text), 41));
}

/* --- ircd_keyvalue_line_len --- */

static void test_keyvalue_line_len(void **state)
{
  /* ":hub.test 761 mdc mdc <63 k> * :<300 v>" = 389 (the bed probe) */
  (void)state;
  assert_int_equal(389, ircd_keyvalue_line_len(8, 3, 3, 63, 1, 300));
  /* the SET bound's worst case: HOSTLEN server, NICKLEN viewer and user
   * target, a 63-byte key set public: 300 still fits 510 */
  assert_true(ircd_keyvalue_line_len(HOSTLEN, NICKLEN, NICKLEN, 63, 1, 300)
              <= BUFSIZE - 2);
  /* ...set private, 294 is the most */
  assert_true(ircd_keyvalue_line_len(HOSTLEN, NICKLEN, NICKLEN, 63, 7, 294)
              <= BUFSIZE - 2);
  assert_true(ircd_keyvalue_line_len(HOSTLEN, NICKLEN, NICKLEN, 63, 7, 295)
              > BUFSIZE - 2);
}

static void test_relay_text_room_none_left(void **state)
{
  /* A target that eats the line (an oper's long $mask, a long
   * nick%host@server) leaves nothing: 0, never a wrapped size_t. */
  (void)state;
  assert_int_equal(0, ircd_relay_text_room(117, 7, 400, 510));
  /* Exactly full: 1 + 100 + 1 + 7 + 1 + 398 + 2 = 510. */
  assert_int_equal(0, ircd_relay_text_room(100, 7, 398, 510));
  /* One byte short of full: one byte of text. */
  assert_int_equal(1, ircd_relay_text_room(100, 7, 397, 510));
}

static void test_relay_text_room_line_is_510(void **state)
{
  /* Room + cut, end to end: a 510-byte client line's text, cut to the
   * room its relayed form leaves, gives a relayed line of exactly 510. */
  char text[499], line[1100];
  const char *src = "sender!u@127.0.0.1";
  size_t room, keep;
  (void)state;
  memset(text, 'a', 498);
  text[498] = '\0';
  room = ircd_relay_text_room(strlen(src), 7, 2, 510);
  keep = ircd_utf8_cut_len(text, 498, room);
  snprintf(line, sizeof(line), ":%s PRIVMSG #t :%.*s", src, (int)keep, text);
  assert_int_equal(510, strlen(line));
}

/* --- ircd_statusmsg_prefix / ircd_statusmsg_unlead (#226) --- */

/* A STATUSMSG target is ONE of @ % + followed by a channel name; the
 * answer is the status, or 0 for anything else. */
static void test_statusmsg_prefix(void **state)
{
  (void)state;
  assert_int_equal('@', ircd_statusmsg_prefix("@#chan"));
  assert_int_equal('%', ircd_statusmsg_prefix("%#chan"));
  assert_int_equal('+', ircd_statusmsg_prefix("+#chan"));
  assert_int_equal('@', ircd_statusmsg_prefix("@&local"));
  /* not a status target */
  assert_int_equal(0, ircd_statusmsg_prefix("#chan"));
  assert_int_equal(0, ircd_statusmsg_prefix("nick"));
  assert_int_equal(0, ircd_statusmsg_prefix("@nick"));
  assert_int_equal(0, ircd_statusmsg_prefix("nick@server"));
  assert_int_equal(0, ircd_statusmsg_prefix("@"));
  assert_int_equal(0, ircd_statusmsg_prefix(""));
  assert_int_equal(0, ircd_statusmsg_prefix(NULL));
  /* combined prefixes are not built (out of scope): not a status target */
  assert_int_equal(0, ircd_statusmsg_prefix("@+#chan"));
  assert_int_equal(0, ircd_statusmsg_prefix("+@#chan"));
  assert_int_equal(0, ircd_statusmsg_prefix("@@#chan"));
  /* other characters are not statuses */
  assert_int_equal(0, ircd_statusmsg_prefix("~#chan"));
  assert_int_equal(0, ircd_statusmsg_prefix("$#chan"));
}

/* The PRIVMSG form's text is the relayed text less EXACTLY the lead the
 * wall form carries for that status -- "<status> " -- and nothing else;
 * a missing or different lead, or nothing after it, is not a PRIVMSG
 * form (NULL: the caller delivers the NOTICE form). */
static void test_statusmsg_unlead(void **state)
{
  const char *t;
  (void)state;
  t = "@ hello";
  assert_ptr_equal(t + 2, ircd_statusmsg_unlead('@', t));
  t = "% hello";
  assert_ptr_equal(t + 2, ircd_statusmsg_unlead('%', t));
  t = "+ hello";
  assert_ptr_equal(t + 2, ircd_statusmsg_unlead('+', t));
  /* a CTCP ACTION keeps its delimiters */
  t = "@ \001ACTION waves\001";
  assert_string_equal("\001ACTION waves\001", ircd_statusmsg_unlead('@', t));
  /* only the one lead: text that itself starts with "@ " keeps it */
  t = "@ @ hi";
  assert_string_equal("@ hi", ircd_statusmsg_unlead('@', t));
  /* a space after the lead is text */
  t = "@  two spaces";
  assert_string_equal(" two spaces", ircd_statusmsg_unlead('@', t));
  /* the lead of another status is not this one's */
  assert_null(ircd_statusmsg_unlead('@', "% hello"));
  assert_null(ircd_statusmsg_unlead('%', "@ hello"));
  assert_null(ircd_statusmsg_unlead('+', "@ hello"));
  /* no lead, a lead without its space, nothing after the lead */
  assert_null(ircd_statusmsg_unlead('@', "hello"));
  assert_null(ircd_statusmsg_unlead('@', "@hello"));
  assert_null(ircd_statusmsg_unlead('@', "@ "));
  assert_null(ircd_statusmsg_unlead('@', "@"));
  assert_null(ircd_statusmsg_unlead('@', ""));
  assert_null(ircd_statusmsg_unlead('@', NULL));
  /* not a status */
  assert_null(ircd_statusmsg_unlead('#', "# hello"));
  assert_null(ircd_statusmsg_unlead('\0', " hello"));
}

/* The origin cut for a status message: both client forms of the text fit
 * 510 bytes, ":src PRIVMSG @#c :<text>" and ":src NOTICE @#c :@ <text>"
 * (what legacy servers show) -- the NOTICE form is one byte longer and
 * binds. */
static void test_statusmsg_room_notice_form_binds(void **state)
{
  size_t src = strlen("sender!u@127.0.0.1"), tgt = strlen("@#t");
  size_t priv = ircd_relay_text_room(src, 7, tgt, 510);
  size_t note = ircd_relay_text_room(src, 6, tgt, 510) - 2;
  (void)state;
  assert_int_equal(priv - 1, note);
}

/* --- string_is_valid_utf8 / string_sanitize_utf8 --- */

/* A line as an IRC client actually sends it: CTCP delimiters and the mIRC
 * formatting codes are bare C0 control bytes, and every one of them is a
 * well-formed single-byte UTF-8 sequence. */
#define CTCP_ACTION_LINE "\001ACTION waves\001"
#define FORMATTED_LINE   "\002bold\002 \037under\037 \003" "04red\003 \035it\035 \017"

static void test_utf8_valid_plain_ascii(void **state)
{
  (void)state;
  assert_int_equal(1, string_is_valid_utf8(""));
  assert_int_equal(1, string_is_valid_utf8("hello world"));
  assert_int_equal(1, string_is_valid_utf8("tab\there\r\n"));
}

static void test_utf8_valid_control_characters(void **state)
{
  (void)state;
  /* CTCP delimiter and the mIRC formatting codes. */
  assert_int_equal(1, string_is_valid_utf8(CTCP_ACTION_LINE));
  assert_int_equal(1, string_is_valid_utf8(FORMATTED_LINE));
  /* Every byte 0x01-0x7F on its own. */
  {
    char one[2] = {0, 0};
    int c;
    for (c = 0x01; c <= 0x7F; c++) {
      one[0] = (char)c;
      assert_int_equal(1, string_is_valid_utf8(one));
    }
  }
}

static void test_utf8_valid_multibyte(void **state)
{
  (void)state;
  assert_int_equal(1, string_is_valid_utf8("caf\303\251"));          /* U+00E9 */
  assert_int_equal(1, string_is_valid_utf8("\342\202\254"));         /* U+20AC */
  assert_int_equal(1, string_is_valid_utf8("\360\237\222\251"));     /* U+1F4A9 */
  assert_int_equal(1, string_is_valid_utf8("\355\237\277"));         /* U+D7FF */
}

static void test_utf8_invalid_sequences(void **state)
{
  (void)state;
  assert_int_equal(0, string_is_valid_utf8("\200"));                 /* lone continuation */
  assert_int_equal(0, string_is_valid_utf8("\300\200"));             /* overlong NUL */
  assert_int_equal(0, string_is_valid_utf8("\301\277"));             /* overlong */
  assert_int_equal(0, string_is_valid_utf8("\340\200\200"));         /* overlong 3-byte */
  assert_int_equal(0, string_is_valid_utf8("\360\200\200\200"));     /* overlong 4-byte */
  assert_int_equal(0, string_is_valid_utf8("\355\240\200"));         /* U+D800 surrogate */
  assert_int_equal(0, string_is_valid_utf8("\342\202"));             /* truncated 3-byte */
  assert_int_equal(0, string_is_valid_utf8("\364\220\200\200"));     /* > U+10FFFF */
  assert_int_equal(0, string_is_valid_utf8("\365\200\200\200"));     /* 0xF5 lead */
  assert_int_equal(0, string_is_valid_utf8("\376\377"));             /* never valid */
  assert_int_equal(0, string_is_valid_utf8("ok then \377 no"));      /* mid-string */
}

static void test_utf8_sanitize_leaves_control_codes_alone(void **state)
{
  char buf[BUFSIZE];
  (void)state;

  strcpy(buf, FORMATTED_LINE);
  assert_int_equal(-1, string_sanitize_utf8(buf));   /* -1 == nothing modified */
  assert_string_equal(buf, FORMATTED_LINE);

  strcpy(buf, CTCP_ACTION_LINE);
  assert_int_equal(-1, string_sanitize_utf8(buf));
  assert_string_equal(buf, CTCP_ACTION_LINE);
}

static void test_utf8_sanitize_replaces_invalid_bytes(void **state)
{
  char buf[BUFSIZE];
  (void)state;

  /* One bad byte becomes the 3-byte U+FFFD, so the string grows by two. */
  strcpy(buf, "bad\377end");
  assert_int_equal((int)strlen("bad") + 3 + (int)strlen("end"),
                   string_sanitize_utf8(buf));
  assert_string_equal(buf, "bad\357\277\275end");

  /* Valid multibyte text survives untouched alongside a bad byte:
   * "caf" (3) + U+00E9 (2) + U+FFFD for the 0x80 (3) + "!" (1) = 9. */
  strcpy(buf, "caf\303\251\200!");
  assert_int_equal(9, string_sanitize_utf8(buf));
  assert_string_equal(buf, "caf\303\251\357\277\275!");
}

static void test_utf8_sanitize_keeps_formatted_line_intact(void **state)
{
  /* The WebSocket text-frame path (s_bsd.c) validates and then sanitizes:
   * a formatted line must come out of both steps byte-for-byte unchanged. */
  char buf[BUFSIZE];
  (void)state;

  strcpy(buf, "\002Rubin\002: Pong!");
  assert_int_equal(1, string_is_valid_utf8(buf));
  assert_int_equal(-1, string_sanitize_utf8(buf));
  assert_string_equal(buf, "\002Rubin\002: Pong!");
}


static void test_utf8_sanitize_returns_minus_one_past_its_window(void **state)
{
  /* string_sanitize_utf8() only scans until its output buffer is nearly
   * full (BUFSIZE), while string_is_valid_utf8() scans the whole string.
   * A long line whose only bad byte sits past that window is therefore
   * "invalid" but sanitizes to -1 == "nothing modified".  s_bsd.c used to
   * assign that straight into the WebSocket frame length, i.e. memcpy() of
   * SIZE_MAX bytes; pin the contract here so it stays visible. */
  char buf[BUFSIZE * 4];
  size_t i;
  (void)state;

  for (i = 0; i < BUFSIZE + 100; i++)
    buf[i] = 'x';
  buf[i++] = (char)0xFF;      /* the one malformed byte, past the window */
  buf[i] = '\0';

  assert_int_equal(0, string_is_valid_utf8(buf));
  assert_int_equal(-1, string_sanitize_utf8(buf));
  assert_int_equal(BUFSIZE + 101, (int)strlen(buf));  /* left untouched */
}

static void test_utf8_sanitize_truncates_at_a_sequence_boundary(void **state)
{
  /* A bad byte inside the window is replaced, and the result is clamped to
   * the working buffer without splitting a multibyte sequence. */
  char buf[BUFSIZE * 4];
  size_t i;
  int n;
  (void)state;

  buf[0] = (char)0x80;        /* lone continuation, inside the window */
  for (i = 1; i < BUFSIZE * 2; i++)
    buf[i] = 'z';
  buf[i] = '\0';

  n = string_sanitize_utf8(buf);
  assert_true(n > 0);
  assert_true(n < BUFSIZE);
  assert_int_equal(n, (int)strlen(buf));
  assert_int_equal(1, string_is_valid_utf8(buf));
}

/* string_is_valid_utf8_len() checks exactly 'len' bytes, a U+0000 among
 * them: a WebSocket TEXT payload or a Close reason is counted bytes, not
 * a C string.  Checked as a C string, everything after the NUL went
 * unseen (RFC 6455 §8.1 asks about the whole message). */
static void test_utf8_valid_len_runs_past_nul(void **state)
{
  (void)state;
  assert_int_equal(1, string_is_valid_utf8_len("ok\0fine", 7));
  assert_int_equal(1, string_is_valid_utf8_len("\0", 1));
  assert_int_equal(1, string_is_valid_utf8_len("caf\303\251\0\342\202\254", 10));
  assert_int_equal(0, string_is_valid_utf8_len("ok\0\377", 4));         /* bad byte past the NUL */
  assert_int_equal(0, string_is_valid_utf8_len("ok\0\303", 4));         /* truncated past the NUL */
  assert_int_equal(0, string_is_valid_utf8_len("\0\0\355\240\200", 5)); /* surrogate past NULs */
  assert_int_equal(0, string_is_valid_utf8_len("\0\360\200\200\200", 5)); /* overlong 4-byte past a NUL */
}

/* ...and no byte past 'len': a sequence the length cuts is invalid even
 * when the bytes after it would complete it. */
static void test_utf8_valid_len_stops_at_len(void **state)
{
  (void)state;
  assert_int_equal(1, string_is_valid_utf8_len("", 0));
  assert_int_equal(1, string_is_valid_utf8_len("\377", 0));               /* nothing to check */
  assert_int_equal(1, string_is_valid_utf8_len("ab\377", 2));
  assert_int_equal(0, string_is_valid_utf8_len("\342\202\254", 2));      /* U+20AC cut short */
  assert_int_equal(0, string_is_valid_utf8_len("\360\237\222\251", 3)); /* U+1F4A9 cut short */
  assert_int_equal(0, string_is_valid_utf8_len("x\303\251", 2));          /* U+00E9 cut short */
  assert_int_equal(1, string_is_valid_utf8_len("\360\237\222\251", 4));

  /* On the heap with no byte to spare, a read past the end is valgrind's */
  {
    static const unsigned char cut[] = { 'o', 'k', 0x00, 0xF0, 0x9F, 0x92 };
    unsigned char *heap = malloc(sizeof(cut));
    size_t n;

    assert_non_null(heap);
    memcpy(heap, cut, sizeof(cut));
    for (n = 0; n <= sizeof(cut); n++)
      assert_int_equal(n <= 3, string_is_valid_utf8_len((char *)heap, n));
    free(heap);
  }
}



/* ---- msgid intrinsic time decode (2026-09 repack) ---- */

static const char *msgid_test_alphabet =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789[]";

static void msgid_encode7(char *out, unsigned long long ms)
{
  int i;
  for (i = 6; i >= 0; i--) {
    out[i] = msgid_test_alphabet[ms & 63];
    ms >>= 6;
  }
  out[7] = '\0';
}

static void test_msgid_decode_roundtrip(void **state)
{
  char id[16];
  char t7[8];
  unsigned long long samples[] = {
    1577836800000ULL,          /* 2020-01-01 floor */
    1788112345678ULL,          /* ~now */
    4102444799999ULL,          /* just under the 2100 ceiling */
  };
  size_t i;
  (void)state;

  for (i = 0; i < sizeof(samples)/sizeof(samples[0]); i++) {
    msgid_encode7(t7, samples[i]);
    snprintf(id, sizeof(id), "Bj" "AAB" "%s" "Ac", t7);
    assert_int_equal((unsigned long long)msgid_decode_time_ms(id), samples[i]);
  }
}

static void test_msgid_decode_rejects(void **state)
{
  (void)state;
  /* Legacy layout: counter high padding decodes to ~0 -> rejected. */
  assert_int_equal(msgid_decode_time_ms("BjAABAAAAAAAAB"), 0);
  /* Garbage char in the time field. */
  assert_int_equal(msgid_decode_time_ms("BjAAB!!!!!!!Ac"), 0);
  /* Too short. */
  assert_int_equal(msgid_decode_time_ms("BjAAB"), 0);
  assert_int_equal(msgid_decode_time_ms(NULL), 0);
  /* Below the 2020 floor (counter-era values). */
  {
    char id[16], t7[8];
    msgid_encode7(t7, 123456ULL);
    snprintf(id, sizeof(id), "BjAAB%sAc", t7);
    assert_int_equal(msgid_decode_time_ms(id), 0);
  }
}

/* #214: only exactly the form generate_msgid() mints decodes. */
static void test_msgid_decode_strict_form(void **state)
{
  char id[40], t7[8];
  const unsigned long long now = 1794500000000ULL;   /* 2026-11 */
  (void)state;

  msgid_encode7(t7, now);
  snprintf(id, sizeof(id), "AB" "AAa" "%s" "LK", t7);
  assert_int_equal((unsigned long long)msgid_decode_time_ms(id), now);

  /* The ids from the #214 report: a real one, and two strings that are
   * not msgids -- "zzzz-unknown" (12 characters, its chars 5..11 happen
   * to read as a 2070 time) used to decode. */
  assert_true(msgid_decode_time_ms("ABAAAaHQReh6LK") != 0);
  assert_int_equal(msgid_decode_time_ms("zzzz-unknown"), 0);
  assert_int_equal(msgid_decode_time_ms("zzzz-not-a-msgid-0000"), 0);

  /* Too short / too long: a minted id with junk appended or cut. */
  snprintf(id, sizeof(id), "AB" "AAa" "%s" "L", t7);
  assert_int_equal(msgid_decode_time_ms(id), 0);
  snprintf(id, sizeof(id), "AB" "AAa" "%s" "LK" "ZZZZZZZZ", t7);
  assert_int_equal(msgid_decode_time_ms(id), 0);
  snprintf(id, sizeof(id), "AB" "AAa" "%s" "LKZ", t7);
  assert_int_equal(msgid_decode_time_ms(id), 0);

  /* A character outside the alphabet anywhere, not just in the time. */
  snprintf(id, sizeof(id), "A-" "AAa" "%s" "LK", t7);
  assert_int_equal(msgid_decode_time_ms(id), 0);
  snprintf(id, sizeof(id), "AB" "A-a" "%s" "LK", t7);
  assert_int_equal(msgid_decode_time_ms(id), 0);
  snprintf(id, sizeof(id), "AB" "AAa" "%s" "L-", t7);
  assert_int_equal(msgid_decode_time_ms(id), 0);
  assert_int_equal(msgid_decode_hlc("zzzz-unknown", NULL, NULL), 0);

  /* The logical counter is 16 bits: 3 chars hold 18, so a first logical
   * char past 'P' (value 15) was never minted. */
  snprintf(id, sizeof(id), "AB" "P[[" "%s" "LK", t7);
  assert_int_equal((unsigned long long)msgid_decode_time_ms(id), now);
  snprintf(id, sizeof(id), "AB" "QAA" "%s" "LK", t7);
  assert_int_equal(msgid_decode_time_ms(id), 0);
}

/* #214: a reference id stamped further ahead of now than the HLC's own
 * forward slack was not minted by this server family. */
/* H9 fix round: each MODE line of a CLEARMODE is named after the event
 * and what it shows -- the same line the same id everywhere, two lines
 * (or one event cut in another order) two ids, at the event's time and
 * never a reveal JOIN's id. */
static void test_msgid_derive_chunk(void **state)
{
  const unsigned long long now = 1794500000000ULL;
  char ev[16], t7[8], a[16], b[16];
  uint64_t ms = 0;
  uint16_t logical = 0;
  (void)state;

  msgid_encode7(t7, now);
  snprintf(ev, sizeof(ev), "AB" "AAa" "%s" "LK", t7);

  assert_int_equal(msgid_derive_chunk(a, sizeof(a), ev, "#c", "-vv x y"), 1);
  assert_int_equal(strlen(a), 14);
  assert_int_equal(msgid_decode_hlc(a, &ms, &logical), 1);
  assert_int_equal((unsigned long long)ms, now);      /* the event's time */
  assert_true(logical & 0x8000);
  assert_string_not_equal(a, ev);
  assert_int_equal(msgid_derive_chunk(b, sizeof(b), ev, "#C", "-vv x y"), 1);
  assert_string_equal(a, b);
  assert_int_equal(msgid_derive_chunk(b, sizeof(b), ev, "#c", "-vv y x"), 1);
  assert_string_not_equal(a, b);
  assert_int_equal(msgid_derive_chunk(b, sizeof(b), ev, "#d", "-vv x y"), 1);
  assert_string_not_equal(a, b);
  /* Not a minted event id: none. */
  assert_int_equal(msgid_derive_chunk(b, sizeof(b), "legacy-id", "#c", "-v x"), 0);
  assert_string_equal(b, "");
}

/* N067: a delayed-join reveal's JOIN is named after the event that shows
 * the member and the member's numeric. */
static void test_msgid_derive_join(void **state)
{
  const unsigned long long now = 1794500000000ULL;   /* 2026-11 */
  char ev[16], ev2[16], t7[8], a[16], b[16];
  uint64_t ms = 0;
  uint16_t logical = 0;
  int n;
  (void)state;

  msgid_encode7(t7, now);
  snprintf(ev, sizeof(ev), "AB" "AAa" "%s" "LK", t7);

  /* A minted-form id, 1 ms before the event: it sorts before the event
   * by time on every server; logical bit 15 marks it (a mint's logical
   * stops at 0x7FFF). */
  assert_int_equal(msgid_derive_join(a, sizeof(a), ev, "#c", "AC", "D4f"), 1);
  assert_int_equal(strlen(a), 14);
  assert_int_equal(msgid_decode_hlc(a, &ms, &logical), 1);
  assert_int_equal((unsigned long long)ms, now - 1);
  assert_true(logical & 0x8000);

  /* The same inputs give the same id: every server agrees, also one
   * that holds the channel's name in another case. */
  assert_int_equal(msgid_derive_join(b, sizeof(b), ev, "#c", "AC", "D4f"), 1);
  assert_string_equal(a, b);
  assert_int_equal(msgid_derive_join(b, sizeof(b), ev, "#C", "AC", "D4f"), 1);
  assert_string_equal(a, b);

  /* One event, several members (a MODE on two, -D): one id each, also
   * when they differ only in one character's case. */
  assert_int_equal(msgid_derive_join(b, sizeof(b), ev, "#c", "AC", "D4g"), 1);
  assert_string_not_equal(a, b);
  assert_int_equal(msgid_derive_join(b, sizeof(b), ev, "#c", "AC", "d4f"), 1);
  assert_string_not_equal(a, b);
  assert_int_equal(msgid_derive_join(b, sizeof(b), ev, "#c", "AD", "D4f"), 1);
  assert_string_not_equal(a, b);
  /* One event, one member, two channels (one line that names both). */
  assert_int_equal(msgid_derive_join(b, sizeof(b), ev, "#d", "AC", "D4f"), 1);
  assert_string_not_equal(a, b);
  /* The parts do not run into each other. */
  assert_int_equal(msgid_derive_join(a, sizeof(a), ev, "#c", "AC", "D4f"), 1);
  assert_int_equal(msgid_derive_join(b, sizeof(b), ev, "f#c", "AC", "D4"), 1);
  assert_string_not_equal(a, b);

  /* One member, every event one server can mint in one millisecond and
   * a run of the counter (logical 0..4095 with the counter in step, as a
   * mint moves both): 4096 ids, all different.  The ids 18 apart that
   * the 9-bit fold gave one JOIN id are among them. */
  {
    static char ids[4096][16];
    char l3[4];

    for (n = 0; n < 4096; n++) {
      l3[0] = 'A';
      l3[1] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789[]"[n >> 6];
      l3[2] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789[]"[n & 63];
      l3[3] = '\0';
      snprintf(ev2, sizeof(ev2), "AB" "%s" "%s" "%s", l3, t7, l3 + 1);
      assert_int_equal(msgid_derive_join(ids[n], sizeof(ids[n]), ev2, "#c", "AC", "D4f"), 1);
    }
    qsort(ids, 4096, sizeof(ids[0]), (int (*)(const void *, const void *))strcmp);
    for (n = 1; n < 4096; n++)
      assert_string_not_equal(ids[n - 1], ids[n]);
  }

  /* Not a minted event id, a missing part, no room: none. */
  assert_int_equal(msgid_derive_join(a, sizeof(a), "zzzz-unknown", "#c", "AC", "D4f"), 0);
  assert_string_equal(a, "");
  assert_int_equal(msgid_derive_join(a, sizeof(a), NULL, "#c", "AC", "D4f"), 0);
  assert_int_equal(msgid_derive_join(a, sizeof(a), ev, NULL, "AC", "D4f"), 0);
  assert_int_equal(msgid_derive_join(a, sizeof(a), ev, "#c", NULL, "D4f"), 0);
  assert_int_equal(msgid_derive_join(a, sizeof(a), ev, "#c", "AC", NULL), 0);
  assert_int_equal(msgid_derive_join(a, 14, ev, "#c", "AC", "D4f"), 0);
}

static void test_msgid_decode_ref_time_bound(void **state)
{
  char id[16], t7[8];
  const unsigned long long now = 1794500000000ULL;
  (void)state;

  msgid_encode7(t7, now + 60000ULL);
  snprintf(id, sizeof(id), "ABAAB%sAc", t7);
  assert_int_equal((unsigned long long)msgid_decode_ref_time_ms(id, now, 60000ULL),
                   now + 60000ULL);   /* at the slack: kept */
  msgid_encode7(t7, now + 60001ULL);
  snprintf(id, sizeof(id), "ABAAB%sAc", t7);
  assert_int_equal(msgid_decode_ref_time_ms(id, now, 60000ULL), 0);
  /* 0 = the feature's "unbounded": only the decoder's own window. */
  assert_int_equal((unsigned long long)msgid_decode_ref_time_ms(id, now, 0),
                   now + 60001ULL);
  /* The past is never bounded (ids outlive their rows: the point of
   * decoding them). */
  msgid_encode7(t7, 1600000000000ULL);
  snprintf(id, sizeof(id), "ABAAB%sAc", t7);
  assert_int_equal((unsigned long long)msgid_decode_ref_time_ms(id, now, 60000ULL),
                   1600000000000ULL);
  /* "ABAABxDxaWtnAF"-style: well-formed, ~50 years ahead. */
  msgid_encode7(t7, now + 50ULL * 365 * 86400 * 1000);
  snprintf(id, sizeof(id), "ABAAB%sAF", t7);
  assert_true(msgid_decode_time_ms(id) != 0);
  assert_int_equal(msgid_decode_ref_time_ms(id, now, 60000ULL), 0);
  /* Malformed stays malformed. */
  assert_int_equal(msgid_decode_ref_time_ms("zzzz-unknown", now, 60000ULL), 0);
  assert_int_equal(msgid_decode_ref_time_ms(NULL, now, 60000ULL), 0);
}

/* ========== ircd_strtoint ========== */

static void test_ircd_strtoint_accepts_ints(void **state)
{
    int v = -7;
    (void)state;
    assert_int_equal(ircd_strtoint("0", &v), 1);
    assert_int_equal(v, 0);
    assert_int_equal(ircd_strtoint("60000", &v), 1);
    assert_int_equal(v, 60000);
    assert_int_equal(ircd_strtoint("-1", &v), 1);
    assert_int_equal(v, -1);
    assert_int_equal(ircd_strtoint("0x10", &v), 1);
    assert_int_equal(v, 16);
    assert_int_equal(ircd_strtoint(" 42 ", &v), 1);
    assert_int_equal(v, 42);
    assert_int_equal(ircd_strtoint("2147483647", &v), 1);
    assert_int_equal(v, 2147483647);
    assert_int_equal(ircd_strtoint("-2147483648", &v), 1);
    assert_int_equal(v, -2147483647 - 1);
}

static void test_ircd_strtoint_refuses_out_of_range(void **state)
{
    int v = 5;
    (void)state;
    /* strtoul into an int made these 0, 1 and -2147483648 */
    assert_int_equal(ircd_strtoint("4294967296", &v), 0);
    assert_int_equal(ircd_strtoint("-4294967295", &v), 0);
    assert_int_equal(ircd_strtoint("2147483648", &v), 0);
    assert_int_equal(ircd_strtoint("-2147483649", &v), 0);
    assert_int_equal(ircd_strtoint("99999999999999999999999", &v), 0);
    assert_int_equal(v, 5);
}

static void test_ircd_strtoint_refuses_junk(void **state)
{
    int v = 5;
    (void)state;
    assert_int_equal(ircd_strtoint("", &v), 0);
    assert_int_equal(ircd_strtoint("   ", &v), 0);
    assert_int_equal(ircd_strtoint("abc", &v), 0);
    assert_int_equal(ircd_strtoint("12abc", &v), 0);
    assert_int_equal(ircd_strtoint("1 2", &v), 0);
    assert_int_equal(ircd_strtoint("TRUE", &v), 0);
    assert_int_equal(ircd_strtoint(NULL, &v), 0);
    assert_int_equal(v, 5);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
    cmocka_unit_test(test_msgid_decode_roundtrip),
    cmocka_unit_test(test_msgid_decode_rejects),
    cmocka_unit_test(test_msgid_decode_strict_form),
    cmocka_unit_test(test_msgid_decode_ref_time_bound),
    cmocka_unit_test(test_msgid_derive_join),
    cmocka_unit_test(test_msgid_derive_chunk),
        /* ircd_strncpy */
        cmocka_unit_test(test_ircd_strncpy_normal),
        cmocka_unit_test(test_ircd_strncpy_truncation),
        cmocka_unit_test(test_ircd_strncpy_empty),

        /* ircd_strcmp */
        cmocka_unit_test(test_ircd_strcmp_equal),
        cmocka_unit_test(test_ircd_strcmp_not_equal),
        cmocka_unit_test(test_ircd_strcmp_irc_special_chars),

        /* ircd_strncmp */
        cmocka_unit_test(test_ircd_strncmp_basic),

        /* unique_name_vector */
        cmocka_unit_test(test_unique_name_vector_basic),
        cmocka_unit_test(test_unique_name_vector_duplicates),
        cmocka_unit_test(test_unique_name_vector_empty_elements),
        cmocka_unit_test(test_unique_name_vector_single),
        cmocka_unit_test(test_unique_name_vector_empty),
        cmocka_unit_test(test_unique_name_vector_limit),

        /* token_vector */
        cmocka_unit_test(test_token_vector_basic),

        /* EmptyString */
        cmocka_unit_test(test_EmptyString_macro),
        cmocka_unit_test(test_EmptyString_expression_argument),

        /* Wildcard detection */
        cmocka_unit_test(test_string_has_wildcards),

        /* Interval parsing */
        cmocka_unit_test(test_ParseInterval_seconds),
        cmocka_unit_test(test_ParseInterval_with_units),
        cmocka_unit_test(test_ParseInterval_combined),

        /* Timestamp validation */
        cmocka_unit_test(test_is_timestamp),

        /* Username/hostname validation */
        cmocka_unit_test(test_valid_username),
        cmocka_unit_test(test_valid_hostname),
        cmocka_unit_test(test_valid_spoofhost),

        /* str_appendf */
        cmocka_unit_test(test_str_appendf_basic),
        cmocka_unit_test(test_str_appendf_clamps_at_buffer_end),
        cmocka_unit_test(test_str_appendf_noop_when_pos_at_end),
        cmocka_unit_test(test_str_appendf_guard_pos_at_or_past_buflen),

        /* csv_contains_token */
        cmocka_unit_test(test_csv_contains_token_empty_denies),
        cmocka_unit_test(test_csv_contains_token_match_and_case),

        /* ircd_clienttagdeny_match */
        cmocka_unit_test(test_ctd_spec_form_denies),
        cmocka_unit_test(test_ctd_plus_form_denies_same),
        cmocka_unit_test(test_ctd_star_denies_all),
        cmocka_unit_test(test_ctd_star_with_negation_exempts_one),
        cmocka_unit_test(test_ctd_negated_plus_form_equivalent),
        cmocka_unit_test(test_ctd_prefix_wildcard_positive),
        cmocka_unit_test(test_ctd_prefix_wildcard_negated_exempts_subtree),
        cmocka_unit_test(test_ctd_exemption_wins_over_denial),
        cmocka_unit_test(test_ctd_spaces_and_empty_entries_ignored),
        cmocka_unit_test(test_ctd_tag_without_plus_never_denied),
        cmocka_unit_test(test_ctd_empty_or_null_list_denies_nothing),
        cmocka_unit_test(test_ircd_strtoint_accepts_ints),
        cmocka_unit_test(test_ircd_strtoint_refuses_out_of_range),
        cmocka_unit_test(test_ircd_strtoint_refuses_junk),
        cmocka_unit_test(test_ctd_value_bearing_tag_matches_by_name),
        cmocka_unit_test(test_ctd_plus_star_is_deny_all),

        /* ircd_reserved_vendor_tag */
        cmocka_unit_test(test_rvt_reserved_names_bare),
        cmocka_unit_test(test_rvt_reserved_names_with_value),
        cmocka_unit_test(test_rvt_afternet_namespace_reserved_whole),
        cmocka_unit_test(test_rvt_other_evilnet_names_pass_through),
        cmocka_unit_test(test_rvt_name_boundary_not_a_byte_prefix),
        cmocka_unit_test(test_rvt_evilnet_empty_name_not_reserved),
        cmocka_unit_test(test_rvt_unrelated_tag_not_reserved),
        cmocka_unit_test(test_rvt_lookalike_shorter_than_prefix),

        /* ircd_clienttagdeny_isupport */
        cmocka_unit_test(test_isup_negation_wins_plain_entry_last),
        cmocka_unit_test(test_isup_negation_wins_plain_entry_not_last),
        cmocka_unit_test(test_isup_exact_duplicate_collapses),
        cmocka_unit_test(test_isup_spaces_trimmed),
        cmocka_unit_test(test_isup_plus_star_normalises_to_star),
        cmocka_unit_test(test_isup_negated_star_never_undoes_deny_all),
        cmocka_unit_test(test_isup_entries_that_vanish),
        cmocka_unit_test(test_isup_empty_or_null_clears),
        cmocka_unit_test(test_isup_zero_outsz_is_a_safe_noop),
        cmocka_unit_test(test_isup_negation_reaches_past_an_overflowed_entry),
        cmocka_unit_test(test_isup_no_room_to_negate_deletes_the_plain_entry),
        cmocka_unit_test(test_isup_outsz_larger_than_bufsize_is_capped),

        /* ircd_strip_reserved_vendor_tags */
        cmocka_unit_test(test_strip_rvt_drops_reserved_keeps_others),
        cmocka_unit_test(test_strip_rvt_afternet_whole_namespace),
        cmocka_unit_test(test_strip_rvt_sidecar_not_mistaken_for_sid),
        cmocka_unit_test(test_strip_rvt_empty_segments_and_null),

        /* ircd_utf8_clamp */
        cmocka_unit_test(test_utf8_clamp_fits_untouched),
        cmocka_unit_test(test_utf8_clamp_ascii_cut),
        cmocka_unit_test(test_utf8_clamp_multibyte_boundary),
        cmocka_unit_test(test_utf8_clamp_keeps_complete_sequence),
        cmocka_unit_test(test_utf8_clamp_null_safe),

        /* ircd_line_body_clamp */
        cmocka_unit_test(test_line_body_clamp_tagged),
        cmocka_unit_test(test_line_body_clamp_untagged),
        cmocka_unit_test(test_line_body_clamp_fits),
        cmocka_unit_test(test_line_body_clamp_utf8),
        cmocka_unit_test(test_line_body_clamp_tag_no_space),
        cmocka_unit_test(test_line_body_clamp_tagged_512_cap),
        cmocka_unit_test(test_line_body_clamp_latin1_run),
        cmocka_unit_test(test_line_body_clamp_utf8_4byte),
        cmocka_unit_test(test_line_body_clamp_stray_continuation),

        /* ircd_utf8_cut_len */
        cmocka_unit_test(test_utf8_cut_len_fits),
        cmocka_unit_test(test_utf8_cut_len_ascii),
        cmocka_unit_test(test_utf8_cut_len_3byte_offsets),
        cmocka_unit_test(test_utf8_cut_len_leading_at_is_text),
        cmocka_unit_test(test_utf8_cut_len_cp1252_agrees_with_clamp),

        /* ircd_relay_text_room */
        cmocka_unit_test(test_relay_text_room_typical),
        cmocka_unit_test(test_relay_text_room_longest_names),
        cmocka_unit_test(test_face_len_host_or_realhost),
        cmocka_unit_test(test_bx_echo_room_frames),
        cmocka_unit_test(test_bx_echo_room_binds_for_short_sources),
        cmocka_unit_test(test_split_len_basic),
        cmocka_unit_test(test_split_len_utf8),
        cmocka_unit_test(test_split_len_colour_code),
        cmocka_unit_test(test_keyvalue_line_len),
        cmocka_unit_test(test_relay_text_room_none_left),
        cmocka_unit_test(test_relay_text_room_line_is_510),

        /* ircd_statusmsg_prefix / ircd_statusmsg_unlead (#226) */
        cmocka_unit_test(test_statusmsg_prefix),
        cmocka_unit_test(test_statusmsg_unlead),
        cmocka_unit_test(test_statusmsg_room_notice_form_binds),

        /* ircd_text_mentions */
        cmocka_unit_test(test_mentions_basic_and_case),
        cmocka_unit_test(test_mentions_boundaries),
        cmocka_unit_test(test_mentions_substring_rejected),
        cmocka_unit_test(test_mentions_null_safe),

        /* ircd_json_escape */
        cmocka_unit_test(test_json_escape_passthrough),
        cmocka_unit_test(test_json_escape_specials),
        cmocka_unit_test(test_json_escape_truncates_cleanly),

        /* ircd_tag_value_unescape */
        cmocka_unit_test(test_tag_unescape_sequences),
        cmocka_unit_test(test_tag_unescape_other_and_trailing),

        /* string_is_valid_utf8 / string_sanitize_utf8 */
        cmocka_unit_test(test_utf8_valid_plain_ascii),
        cmocka_unit_test(test_utf8_valid_control_characters),
        cmocka_unit_test(test_utf8_valid_multibyte),
        cmocka_unit_test(test_utf8_invalid_sequences),
        cmocka_unit_test(test_utf8_sanitize_leaves_control_codes_alone),
        cmocka_unit_test(test_utf8_sanitize_replaces_invalid_bytes),
        cmocka_unit_test(test_utf8_sanitize_keeps_formatted_line_intact),
        cmocka_unit_test(test_utf8_sanitize_returns_minus_one_past_its_window),
        cmocka_unit_test(test_utf8_sanitize_truncates_at_a_sequence_boundary),
        cmocka_unit_test(test_utf8_valid_len_runs_past_nul),
        cmocka_unit_test(test_utf8_valid_len_stops_at_len),
        cmocka_unit_test(test_utf8_strcasestr_folds_scripts),
        cmocka_unit_test(test_utf8_strcasestr_ignores_what_does_not_fold),
        cmocka_unit_test(test_utf8_strcasestr_no_false_hits_from_bytes),
        cmocka_unit_test(test_utf8_strcasestr_ascii_needle_high_bytes),
        cmocka_unit_test(test_utf8_strcasestr_edges),
        cmocka_unit_test(test_utf8_needle_finds_what_the_old_scan_found),
        cmocka_unit_test(test_utf8_needle_find_is_linear),
        cmocka_unit_test(test_utf8_needle_too_long),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
