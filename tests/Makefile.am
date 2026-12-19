# Makefile prototype

AUTOMAKE_OPTIONS = foreign

EXTRA_DIST              = $(offline_scripts) README \
	run_all test test.pl \
	mtrace_wrapper valgrind_wrapper \
	test_parser.txt test_adopt_roll.txt \
	test_rfc_examples.txt test_live.txt

TESTS_ENVIRONMENT       = top_srcdir=$(top_srcdir) \
				top_builddir=$(abs_top_builddir) \
				srcdir=$(srcdir)

offline_scripts = run_single_parser \
		run_single_adopt_roll \
		run_single_rfc_examples \
		run_single_tdns run_many_tdns

check_PROGRAMS = test_response_error
TESTS = $(offline_scripts) test_response_error
EXTRA_DIST += test_spfd_udp.py

.PHONY: check-local
check-local:
	$(TESTS_ENVIRONMENT) python3 $(srcdir)/test_spfd_udp.py

test_response_error_SOURCES = test_response_error.c
test_response_error_CPPFLAGS = -I$(top_srcdir)/src/include -I$(top_srcdir)/src
test_response_error_LDADD = $(top_builddir)/src/libspf2/libspf2.la

check_PROGRAMS += test_rcpt_domain
TESTS += test_rcpt_domain
test_rcpt_domain_CPPFLAGS = $(test_response_error_CPPFLAGS)
test_rcpt_domain_LDADD = $(test_response_error_LDADD)

check_PROGRAMS += test_explanation
TESTS += test_explanation
test_explanation_CPPFLAGS = $(test_response_error_CPPFLAGS)
test_explanation_LDADD = $(test_response_error_LDADD)

check_PROGRAMS += test_dns_failure
TESTS += test_dns_failure
test_dns_failure_CPPFLAGS = $(test_response_error_CPPFLAGS)
test_dns_failure_LDADD = $(test_response_error_LDADD)

# Live DNS tests depend on external records and are not build checks.
EXTRA_DIST += run_single_live run_many_live

.PHONY: check-live
check-live:
	$(TESTS_ENVIRONMENT) $(srcdir)/run_single_live
	$(TESTS_ENVIRONMENT) $(srcdir)/run_many_live
# also tests_single_valgrind tests_many_valgrind

distclean-local:
	-rm -rf .valgrind *.out
