/* crule_cmocka.c - CMocka unit tests for connection rules
 *
 * Tests the connection rule grammar parser used for server link rules
 * and the rule functions that do not need a live network: me() and
 * absent().  The test includes the server's own crule.c, so it checks
 * the parser and function table the server runs, not a copy.
 *
 * Grammar:
 *   rule:      orexpr END
 *   orexpr:    andexpr | andexpr || orexpr
 *   andexpr:   primary | primary && andexpr
 *   primary:   function | ! primary | ( orexpr )
 *   function:  word ( ) | word ( arglist )
 *   arglist:   word | word , arglist
 */

#include "config.h"

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <cmocka.h>

#include "../crule.c"

/* ====================================================================
 * Globals crule.c reads (me is in test_stub.c)
 * ==================================================================== */

struct Client *GlobalClientList;
time_t CurrentTime;
int HighestFd = -1;
struct Client *LocalClientArray[MAXCONNECTIONS];

/** A server or user on the fake network. */
static struct Client net[4];

/** Put this server, named \a name and started at \a started, on an
 * otherwise empty network with an empty last-seen record. */
static void net_reset(const char *name, time_t started)
{
    memset(&me, 0, sizeof(me));
    memset(net, 0, sizeof(net));
    memset(crule_seen, 0, sizeof(crule_seen));
    ircd_strncpy(cli_name(&me), name, sizeof(cli_name(&me)));
    cli_status(&me) = STAT_ME;
    cli_firsttime(&me) = started;
    GlobalClientList = &me;
    CurrentTime = started;
}

/** Add a client named \a name with status \a status to the network. */
static void net_add(int i, const char *name, int status)
{
    ircd_strncpy(cli_name(&net[i]), name, sizeof(cli_name(&net[i])));
    cli_status(&net[i]) = status;
    cli_next(&net[i]) = GlobalClientList;
    GlobalClientList = &net[i];
}

/** Parse and evaluate \a text once. */
static int eval_rule(const char *text)
{
    struct CRuleNode *rule = crule_parse(text);
    int result;

    assert_non_null(rule);
    result = crule_eval(rule);
    crule_free(&rule);
    return result;
}

/* ========== Basic Parsing Tests ========== */

static void test_parse_empty_rule(void **state)
{
    (void)state;
    struct CRuleNode *rule;

    /* Empty string should fail to parse */
    rule = crule_parse("");
    assert_null(rule);
}

static void test_parse_simple_function_no_args(void **state)
{
    (void)state;
    struct CRuleNode *rule;

    /* directop() takes no arguments */
    rule = crule_parse("directop()");
    assert_non_null(rule);
    assert_ptr_equal(rule->funcptr, crule_directop);
    assert_int_equal(rule->numargs, 0);
    crule_free(&rule);
    assert_null(rule);
}

static void test_parse_simple_function_one_arg(void **state)
{
    (void)state;
    struct CRuleNode *rule;

    /* connected() takes one argument */
    rule = crule_parse("connected(*.example.com)");
    assert_non_null(rule);
    assert_ptr_equal(rule->funcptr, crule_connected);
    assert_int_equal(rule->numargs, 1);
    assert_string_equal((char*)rule->arg[0], "*.example.com");
    crule_free(&rule);
    assert_null(rule);
}

static void test_parse_simple_function_two_args(void **state)
{
    (void)state;
    struct CRuleNode *rule;

    /* via() takes two arguments */
    rule = crule_parse("via(hub.*, *.leaf.net)");
    assert_non_null(rule);
    assert_ptr_equal(rule->funcptr, crule_via);
    assert_int_equal(rule->numargs, 2);
    assert_string_equal((char*)rule->arg[0], "hub.*");
    assert_string_equal((char*)rule->arg[1], "*.leaf.net");
    crule_free(&rule);
    assert_null(rule);
}

static void test_parse_directcon(void **state)
{
    (void)state;
    struct CRuleNode *rule;

    rule = crule_parse("directcon(irc.example.*)");
    assert_non_null(rule);
    assert_ptr_equal(rule->funcptr, crule_directcon);
    assert_int_equal(rule->numargs, 1);
    assert_string_equal((char*)rule->arg[0], "irc.example.*");
    crule_free(&rule);
}

/* ========== NOT Operator Tests ========== */

static void test_parse_not_operator(void **state)
{
    (void)state;
    struct CRuleNode *rule;

    rule = crule_parse("!directop()");
    assert_non_null(rule);
    assert_ptr_equal(rule->funcptr, crule__not);
    assert_int_equal(rule->numargs, 1);
    struct CRuleNode *child = (struct CRuleNode*)rule->arg[0];
    assert_non_null(child);
    assert_ptr_equal(child->funcptr, crule_directop);
    crule_free(&rule);
}

static void test_parse_double_not(void **state)
{
    (void)state;
    struct CRuleNode *rule;

    rule = crule_parse("!!directop()");
    assert_non_null(rule);
    assert_ptr_equal(rule->funcptr, crule__not);
    struct CRuleNode *child = (struct CRuleNode*)rule->arg[0];
    assert_non_null(child);
    assert_ptr_equal(child->funcptr, crule__not);
    struct CRuleNode *grandchild = (struct CRuleNode*)child->arg[0];
    assert_non_null(grandchild);
    assert_ptr_equal(grandchild->funcptr, crule_directop);
    crule_free(&rule);
}

/* ========== AND Operator Tests ========== */

static void test_parse_and_operator(void **state)
{
    (void)state;
    struct CRuleNode *rule;

    rule = crule_parse("directop() && connected(*)");
    assert_non_null(rule);
    assert_ptr_equal(rule->funcptr, crule__andor);
    assert_int_equal(rule->numargs, 3);
    assert_null(rule->arg[2]); /* NULL means AND */

    struct CRuleNode *left = (struct CRuleNode*)rule->arg[0];
    struct CRuleNode *right = (struct CRuleNode*)rule->arg[1];
    assert_non_null(left);
    assert_non_null(right);
    assert_ptr_equal(left->funcptr, crule_directop);
    assert_ptr_equal(right->funcptr, crule_connected);
    crule_free(&rule);
}

static void test_parse_chained_and(void **state)
{
    (void)state;
    struct CRuleNode *rule;

    rule = crule_parse("directop() && connected(*) && directcon(hub.*)");
    assert_non_null(rule);
    assert_ptr_equal(rule->funcptr, crule__andor);
    crule_free(&rule);
}

/* ========== OR Operator Tests ========== */

static void test_parse_or_operator(void **state)
{
    (void)state;
    struct CRuleNode *rule;

    rule = crule_parse("directop() || connected(*)");
    assert_non_null(rule);
    assert_ptr_equal(rule->funcptr, crule__andor);
    assert_int_equal(rule->numargs, 3);
    assert_non_null(rule->arg[2]); /* non-NULL means OR */

    struct CRuleNode *left = (struct CRuleNode*)rule->arg[0];
    struct CRuleNode *right = (struct CRuleNode*)rule->arg[1];
    assert_non_null(left);
    assert_non_null(right);
    assert_ptr_equal(left->funcptr, crule_directop);
    assert_ptr_equal(right->funcptr, crule_connected);
    crule_free(&rule);
}

static void test_parse_chained_or(void **state)
{
    (void)state;
    struct CRuleNode *rule;

    rule = crule_parse("directop() || connected(*) || directcon(hub.*)");
    assert_non_null(rule);
    assert_ptr_equal(rule->funcptr, crule__andor);
    assert_non_null(rule->arg[2]); /* OR */
    crule_free(&rule);
}

/* ========== Precedence Tests ========== */

static void test_parse_and_or_precedence(void **state)
{
    (void)state;
    struct CRuleNode *rule;

    /* AND has higher precedence than OR */
    rule = crule_parse("directop() || connected(*) && directcon(hub.*)");
    assert_non_null(rule);
    assert_ptr_equal(rule->funcptr, crule__andor);
    assert_non_null(rule->arg[2]); /* OR at top level */
    crule_free(&rule);
}

static void test_parse_parentheses_override(void **state)
{
    (void)state;
    struct CRuleNode *rule;

    /* Parentheses override normal precedence */
    rule = crule_parse("(directop() || connected(*)) && directcon(hub.*)");
    assert_non_null(rule);
    assert_ptr_equal(rule->funcptr, crule__andor);
    assert_null(rule->arg[2]); /* AND at top level */

    struct CRuleNode *left = (struct CRuleNode*)rule->arg[0];
    assert_non_null(left);
    assert_ptr_equal(left->funcptr, crule__andor);
    assert_non_null(left->arg[2]); /* OR */
    crule_free(&rule);
}

static void test_parse_nested_parentheses(void **state)
{
    (void)state;
    struct CRuleNode *rule;

    rule = crule_parse("((directop()))");
    assert_non_null(rule);
    assert_ptr_equal(rule->funcptr, crule_directop);
    crule_free(&rule);
}

/* ========== Error Handling Tests ========== */

static void test_parse_unknown_function(void **state)
{
    (void)state;
    struct CRuleNode *rule;

    rule = crule_parse("unknownfunc()");
    assert_null(rule);
}

static void test_parse_wrong_arg_count(void **state)
{
    (void)state;
    struct CRuleNode *rule;

    /* directop takes 0 args */
    rule = crule_parse("directop(extra)");
    assert_null(rule);

    /* connected takes 1 arg */
    rule = crule_parse("connected()");
    assert_null(rule);

    /* via takes 2 args */
    rule = crule_parse("via(only.one)");
    assert_null(rule);
}

static void test_parse_unclosed_paren(void **state)
{
    (void)state;
    struct CRuleNode *rule;

    rule = crule_parse("(directop()");
    assert_null(rule);

    rule = crule_parse("directop(");
    assert_null(rule);
}

static void test_parse_unexpected_token(void **state)
{
    (void)state;
    struct CRuleNode *rule;

    rule = crule_parse("directop())");
    assert_null(rule);

    rule = crule_parse("directop() &&");
    assert_null(rule);

    rule = crule_parse("directop() ||");
    assert_null(rule);
}

static void test_parse_invalid_characters(void **state)
{
    (void)state;
    struct CRuleNode *rule;

    rule = crule_parse("@invalid");
    assert_null(rule);

    /* Single & is invalid */
    rule = crule_parse("directop() & connected(*)");
    assert_null(rule);

    /* Single | is invalid */
    rule = crule_parse("directop() | connected(*)");
    assert_null(rule);
}

/* ========== Whitespace Handling Tests ========== */

static void test_parse_extra_whitespace(void **state)
{
    (void)state;
    struct CRuleNode *rule;

    rule = crule_parse("  directop(  )  ");
    assert_non_null(rule);
    assert_ptr_equal(rule->funcptr, crule_directop);
    crule_free(&rule);

    rule = crule_parse("directop()  &&  connected(*)");
    assert_non_null(rule);
    assert_ptr_equal(rule->funcptr, crule__andor);
    crule_free(&rule);
}

static void test_parse_tabs(void **state)
{
    (void)state;
    struct CRuleNode *rule;

    rule = crule_parse("\tdirectop()\t&&\tconnected(*)\t");
    assert_non_null(rule);
    crule_free(&rule);
}

/* ========== Colon Terminator Tests ========== */

static void test_parse_colon_terminator(void **state)
{
    (void)state;
    struct CRuleNode *rule;

    rule = crule_parse("directop():extra stuff ignored");
    assert_non_null(rule);
    assert_ptr_equal(rule->funcptr, crule_directop);
    crule_free(&rule);
}

/* ========== Wildcard Pattern Tests ========== */

static void test_parse_wildcard_patterns(void **state)
{
    (void)state;
    struct CRuleNode *rule;

    rule = crule_parse("connected(*.net)");
    assert_non_null(rule);
    assert_string_equal((char*)rule->arg[0], "*.net");
    crule_free(&rule);

    rule = crule_parse("connected(irc?.example.com)");
    assert_non_null(rule);
    assert_string_equal((char*)rule->arg[0], "irc?.example.com");
    crule_free(&rule);

    /* Use separate string to avoid trigraph warning */
    rule = crule_parse("connected(irc*.example.net)");
    assert_non_null(rule);
    assert_string_equal((char*)rule->arg[0], "irc*.example.net");
    crule_free(&rule);
}

static void test_parse_hostname_patterns(void **state)
{
    (void)state;
    struct CRuleNode *rule;

    rule = crule_parse("connected(irc.server.example.com)");
    assert_non_null(rule);
    assert_string_equal((char*)rule->arg[0], "irc.server.example.com");
    crule_free(&rule);

    rule = crule_parse("connected(irc-server.example-net.com)");
    assert_non_null(rule);
    assert_string_equal((char*)rule->arg[0], "irc-server.example-net.com");
    crule_free(&rule);
}

/* ========== Evaluation Tests ========== */

static void test_eval_functions_return_zero(void **state)
{
    (void)state;
    struct CRuleNode *rule;
    int result;

    /* On a network of this server alone, with no oper, every
     * function here is false */
    net_reset("leaf-a.example.net", 1000);
    rule = crule_parse("directop()");
    assert_non_null(rule);
    result = crule_eval(rule);
    assert_int_equal(result, 0);
    crule_free(&rule);

    /* NOT of 0 is 1 */
    rule = crule_parse("!directop()");
    assert_non_null(rule);
    result = crule_eval(rule);
    assert_int_equal(result, 1);
    crule_free(&rule);

    /* 0 && 0 = 0 */
    rule = crule_parse("directop() && connected(*)");
    assert_non_null(rule);
    result = crule_eval(rule);
    assert_int_equal(result, 0);
    crule_free(&rule);

    /* 0 || 0 = 0 */
    rule = crule_parse("directop() || connected(*)");
    assert_non_null(rule);
    result = crule_eval(rule);
    assert_int_equal(result, 0);
    crule_free(&rule);

    /* !0 || 0 = 1 */
    rule = crule_parse("!directop() || connected(*)");
    assert_non_null(rule);
    result = crule_eval(rule);
    assert_int_equal(result, 1);
    crule_free(&rule);
}

/* ========== Complex Expression Tests ========== */

static void test_parse_complex_expression(void **state)
{
    (void)state;
    struct CRuleNode *rule;

    rule = crule_parse("!directop() || !connected(hub.*)");
    assert_non_null(rule);
    crule_free(&rule);

    rule = crule_parse("(directop() || connected(hub.*)) && !connected(leaf.*)");
    assert_non_null(rule);
    crule_free(&rule);
}

static void test_parse_via_with_wildcards(void **state)
{
    (void)state;
    struct CRuleNode *rule;

    rule = crule_parse("via(hub.*.net, *.leaf.*)");
    assert_non_null(rule);
    assert_ptr_equal(rule->funcptr, crule_via);
    assert_int_equal(rule->numargs, 2);
    assert_string_equal((char*)rule->arg[0], "hub.*.net");
    assert_string_equal((char*)rule->arg[1], "*.leaf.*");
    crule_free(&rule);
}

/* ========== me() and absent(): parsing ========== */

static void test_parse_me(void **state)
{
    (void)state;
    struct CRuleNode *rule;

    rule = crule_parse("me(hub-*)");
    assert_non_null(rule);
    assert_ptr_equal(rule->funcptr, crule_me);
    assert_int_equal(rule->numargs, 1);
    assert_string_equal((char*)rule->arg[0], "hub-*");
    crule_free(&rule);

    rule = crule_parse("!me(hub-*) && directcon(*)");
    assert_non_null(rule);
    crule_free(&rule);
}

static void test_parse_absent(void **state)
{
    (void)state;
    struct CRuleNode *rule;

    rule = crule_parse("absent(hub-us1.*, 300)");
    assert_non_null(rule);
    assert_ptr_equal(rule->funcptr, crule_absent);
    assert_int_equal(rule->numargs, 2);
    assert_string_equal((char*)rule->arg[0], "hub-us1.*");
    assert_string_equal((char*)rule->arg[1], "300");
    crule_free(&rule);

    rule = crule_parse("absent(hub-us1.*, 0)");
    assert_non_null(rule);
    crule_free(&rule);

    rule = crule_parse("me(leaf-b.*) && !absent(hub-eu1.*, 300)");
    assert_non_null(rule);
    crule_free(&rule);
}

static void test_parse_me_absent_wrong_arg_count(void **state)
{
    (void)state;

    assert_null(crule_parse("me()"));
    assert_null(crule_parse("me(a.*, b.*)"));
    assert_null(crule_parse("absent()"));
    assert_null(crule_parse("absent(hub.*)"));
    assert_null(crule_parse("absent(hub.*, 300, 5)"));
}

static void test_parse_absent_seconds_not_a_number(void **state)
{
    (void)state;

    assert_null(crule_parse("absent(hub.*, abc)"));
    assert_null(crule_parse("absent(hub.*, 30s)"));
    assert_null(crule_parse("absent(hub.*, 5m)"));
    assert_null(crule_parse("absent(hub.*, -1)"));
    assert_null(crule_parse("absent(hub.*, 3.5)"));
    assert_null(crule_parse("absent(hub.*, *)"));
    assert_null(crule_parse("absent(hub.*, 3 00)"));
}

static void test_parse_word_may_start_with_digit(void **state)
{
    (void)state;
    struct CRuleNode *rule;

    rule = crule_parse("connected(4.example.net)");
    assert_non_null(rule);
    assert_string_equal((char*)rule->arg[0], "4.example.net");
    crule_free(&rule);

    /* A digit-led function name is still an unknown function. */
    assert_null(crule_parse("3me(x)"));
}

/* ========== me(): evaluation ========== */

static void test_eval_me(void **state)
{
    (void)state;

    net_reset("leaf-a.example.net", 1000);
    assert_int_equal(eval_rule("me(leaf-a.*)"), 1);
    assert_int_equal(eval_rule("me(LEAF-A.example.NET)"), 1);
    assert_int_equal(eval_rule("me(*)"), 1);
    assert_int_equal(eval_rule("me(leaf-b.*)"), 0);
    assert_int_equal(eval_rule("me(hub-*)"), 0);
    assert_int_equal(eval_rule("!me(hub-*)"), 1);
}

/* ========== absent(): evaluation ========== */

static void test_eval_absent_never_seen_counts_from_start(void **state)
{
    (void)state;

    net_reset("leaf-a.example.net", 1000);
    CurrentTime = 1299;
    assert_int_equal(eval_rule("absent(hub-us1.*, 300)"), 0);
    CurrentTime = 1300;
    assert_int_equal(eval_rule("absent(hub-us1.*, 300)"), 1);
    assert_int_equal(eval_rule("absent(hub-us1.*, 0)"), 1);
}

static void test_eval_absent_false_while_present(void **state)
{
    (void)state;

    net_reset("leaf-a.example.net", 1000);
    net_add(0, "hub-us1.example.net", STAT_SERVER);
    CurrentTime = 100000;
    assert_int_equal(eval_rule("absent(hub-us1.*, 300)"), 0);
    assert_int_equal(eval_rule("absent(hub-us1.*, 0)"), 0);
    assert_int_equal(eval_rule("absent(hub-eu1.*, 300)"), 1);
}

static void test_eval_absent_ignores_users_and_me(void **state)
{
    (void)state;

    /* A nickname matching a dotless mask is not a server. */
    net_reset("leaf-a.example.net", 1000);
    net_add(0, "hub", STAT_USER);
    CurrentTime = 1300;
    assert_int_equal(eval_rule("absent(hub, 300)"), 1);
    assert_int_equal(eval_rule("absent(h*, 300)"), 1);

    /* This server is not "on the network" for absent(). */
    assert_int_equal(eval_rule("absent(leaf-a.*, 300)"), 1);

}

/* ========== connected() and via(): servers only ========== */

/** The link each fake client came in over (cli_from()). */
static struct Connection net_conn[4];

/** Make net[i] a client that came in over the link net[link]. */
static void net_from(int i, int link)
{
    con_client(&net_conn[link]) = &net[link];
    cli_connect(&net[i]) = &net_conn[link];
}

static void test_eval_connected_servers_only(void **state)
{
    (void)state;

    net_reset("leaf-a.example.net", 1000);
    net_add(0, "hub", STAT_USER);
    net_add(1, "hub-us1.example.net", STAT_SERVER);

    /* Neither a nickname nor this server counts. */
    assert_int_equal(eval_rule("connected(hub)"), 0);
    assert_int_equal(eval_rule("connected(leaf-a.*)"), 0);
    assert_int_equal(eval_rule("connected(hub-us1.*)"), 1);
    assert_int_equal(eval_rule("connected(*)"), 1);
}

static void test_eval_via_servers_only(void **state)
{
    (void)state;

    /* hub-us1 is our link; hub-eu1 and the user "hub" are behind it. */
    net_reset("leaf-a.example.net", 1000);
    net_add(0, "hub-us1.example.net", STAT_SERVER);
    net_add(1, "hub-eu1.example.net", STAT_SERVER);
    net_add(2, "hub", STAT_USER);
    net_from(0, 0);
    net_from(1, 0);
    net_from(2, 0);

    assert_int_equal(eval_rule("via(hub-us1.*, hub-eu1.*)"), 1);
    assert_int_equal(eval_rule("via(hub-us1.*, hub)"), 0);
    assert_int_equal(eval_rule("via(hub-eu1.*, hub-eu1.*)"), 0);
}

static void test_eval_absent_counts_from_departure(void **state)
{
    (void)state;

    net_reset("leaf-a.example.net", 1000);
    crule_server_left("hub-us1.example.net", 5000);
    CurrentTime = 5299;
    assert_int_equal(eval_rule("absent(hub-us1.*, 300)"), 0);
    CurrentTime = 5300;
    assert_int_equal(eval_rule("absent(hub-us1.*, 300)"), 1);

    /* Leaving again restarts the clock, in the same slot. */
    crule_server_left("HUB-US1.example.net", 6000);
    assert_int_equal(eval_rule("absent(hub-us1.*, 300)"), 0);
    CurrentTime = 6300;
    assert_int_equal(eval_rule("absent(hub-us1.*, 300)"), 1);
    assert_string_equal(crule_seen[0].name, "HUB-US1.example.net");
    assert_string_equal(crule_seen[1].name, "");
}

static void test_eval_absent_latest_of_matching(void **state)
{
    (void)state;

    net_reset("leaf-a.example.net", 1000);
    crule_server_left("hub-us1.example.net", 5000);
    crule_server_left("hub-us2.example.net", 5100);
    crule_server_left("hub-eu1.example.net", 9000);
    CurrentTime = 5399;
    assert_int_equal(eval_rule("absent(hub-us*, 300)"), 0);
    CurrentTime = 5400;
    assert_int_equal(eval_rule("absent(hub-us*, 300)"), 1);

    /* One matching server still up is enough to make it false. */
    net_add(0, "hub-us2.example.net", STAT_SERVER);
    assert_int_equal(eval_rule("absent(hub-us*, 300)"), 0);
    assert_int_equal(eval_rule("absent(hub-us1.*, 300)"), 1);
}

static void test_eval_absent_clock_behind(void **state)
{
    (void)state;

    net_reset("leaf-a.example.net", 1000);
    crule_server_left("hub-us1.example.net", 5000);
    CurrentTime = 4000;
    assert_int_equal(eval_rule("absent(hub-us1.*, 0)"), 0);
}

static void test_eval_absent_huge_seconds(void **state)
{
    (void)state;

    net_reset("leaf-a.example.net", 1000);
    CurrentTime = 1000000;
    assert_int_equal(
        eval_rule("absent(hub.*, 99999999999999999999999999999999)"), 0);
}

static void test_seen_record_evicts_oldest(void **state)
{
    (void)state;
    char name[HOSTLEN + 1];
    int i;

    net_reset("leaf-a.example.net", 1000);
    /* Fill the record; s7 left first, at 2000. */
    for (i = 0; i < CR_SEEN_MAX; i++) {
        snprintf(name, sizeof(name), "s%d.example.net", i);
        crule_server_left(name, i == 7 ? 2000 : 3000 + i);
    }
    crule_server_left("new.example.net", 9000);

    /* s7 is gone, so it counts from the start (1000) again; the rest
     * keep their own times. */
    CurrentTime = 3000;
    assert_int_equal(eval_rule("absent(s7.*, 1500)"), 1);
    assert_int_equal(eval_rule("absent(s0.*, 1)"), 0);
    CurrentTime = 3001;
    assert_int_equal(eval_rule("absent(s0.*, 1)"), 1);
    CurrentTime = 9000;
    assert_int_equal(eval_rule("absent(new.*, 1)"), 0);
    assert_int_equal(eval_rule("absent(s8.*, 1)"), 1);
}

static void test_seen_record_reuses_free_slot_after_own(void **state)
{
    (void)state;

    /* A server already in the record keeps its slot even when an
     * earlier one is free. */
    net_reset("leaf-a.example.net", 1000);
    strcpy(crule_seen[3].name, "hub.example.net");
    crule_seen[3].left = 2000;
    crule_server_left("hub.example.net", 2500);
    assert_string_equal(crule_seen[0].name, "");
    assert_int_equal(crule_seen[3].left, 2500);
}

/* ========== Main ========== */

int main(void)
{
    const struct CMUnitTest tests[] = {
        /* Basic parsing */
        cmocka_unit_test(test_parse_empty_rule),
        cmocka_unit_test(test_parse_simple_function_no_args),
        cmocka_unit_test(test_parse_simple_function_one_arg),
        cmocka_unit_test(test_parse_simple_function_two_args),
        cmocka_unit_test(test_parse_directcon),

        /* NOT operator */
        cmocka_unit_test(test_parse_not_operator),
        cmocka_unit_test(test_parse_double_not),

        /* AND operator */
        cmocka_unit_test(test_parse_and_operator),
        cmocka_unit_test(test_parse_chained_and),

        /* OR operator */
        cmocka_unit_test(test_parse_or_operator),
        cmocka_unit_test(test_parse_chained_or),

        /* Precedence */
        cmocka_unit_test(test_parse_and_or_precedence),
        cmocka_unit_test(test_parse_parentheses_override),
        cmocka_unit_test(test_parse_nested_parentheses),

        /* Error handling */
        cmocka_unit_test(test_parse_unknown_function),
        cmocka_unit_test(test_parse_wrong_arg_count),
        cmocka_unit_test(test_parse_unclosed_paren),
        cmocka_unit_test(test_parse_unexpected_token),
        cmocka_unit_test(test_parse_invalid_characters),

        /* Whitespace */
        cmocka_unit_test(test_parse_extra_whitespace),
        cmocka_unit_test(test_parse_tabs),

        /* Colon terminator */
        cmocka_unit_test(test_parse_colon_terminator),

        /* Wildcards */
        cmocka_unit_test(test_parse_wildcard_patterns),
        cmocka_unit_test(test_parse_hostname_patterns),

        /* Evaluation */
        cmocka_unit_test(test_eval_functions_return_zero),

        /* Complex expressions */
        cmocka_unit_test(test_parse_complex_expression),
        cmocka_unit_test(test_parse_via_with_wildcards),

        /* me() and absent() */
        cmocka_unit_test(test_parse_me),
        cmocka_unit_test(test_parse_absent),
        cmocka_unit_test(test_parse_me_absent_wrong_arg_count),
        cmocka_unit_test(test_parse_absent_seconds_not_a_number),
        cmocka_unit_test(test_parse_word_may_start_with_digit),
        cmocka_unit_test(test_eval_me),
        cmocka_unit_test(test_eval_absent_never_seen_counts_from_start),
        cmocka_unit_test(test_eval_absent_false_while_present),
        cmocka_unit_test(test_eval_absent_ignores_users_and_me),
        cmocka_unit_test(test_eval_connected_servers_only),
        cmocka_unit_test(test_eval_via_servers_only),
        cmocka_unit_test(test_eval_absent_counts_from_departure),
        cmocka_unit_test(test_eval_absent_latest_of_matching),
        cmocka_unit_test(test_eval_absent_clock_behind),
        cmocka_unit_test(test_eval_absent_huge_seconds),
        cmocka_unit_test(test_seen_record_evicts_oldest),
        cmocka_unit_test(test_seen_record_reuses_free_slot_after_own),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
