#include "spf_sys_config.h"
#include <stdio.h>
#include "spf.h"

static SPF_dns_rr_t *
fail_lookup(SPF_dns_server_t *server, const char *domain, ns_type type, int cache)
{
	return NULL;
}

int
main(void)
{
	static const char *records[] = {
		NULL, "v=spf1 a", "v=spf1 mx", "v=spf1 ptr",
		"v=spf1 exists:host.test", "v=spf1 include:other.test",
		"v=spf1 redirect=other.test"
	};
	SPF_server_t *server = SPF_server_new(SPF_DNS_CACHE, 0);
	SPF_request_t *request;
	SPF_response_t *response;
	SPF_errcode_t err;
	size_t i;

	if (!server || !server->resolver->layer_below)
		return 1;
	server->resolver->layer_below->lookup = fail_lookup;
	request = SPF_request_new(server);
	if (!request || SPF_request_set_ipv4_str(request, "192.0.2.1") ||
			SPF_request_set_env_from(request, "sender@example.test"))
		return 1;

	for (i = 0; i < sizeof(records) / sizeof(records[0]); i++) {
		if (records[i])
			err = SPF_request_query_fallback(request, &response, records[i]);
		else
			err = SPF_request_query_mailfrom(request, &response);
		if (err != SPF_E_NO_MEMORY || !response ||
				SPF_response_result(response) != SPF_RESULT_TEMPERROR) {
			fprintf(stderr, "Expected temporary error for %s, got %d\n",
					records[i] ? records[i] : "mailfrom", err);
			return 1;
		}
		SPF_response_free(response);
	}

	/* The optional explanation must not change a completed SPF decision. */
	if (SPF_request_query_fallback(request, &response,
				"v=spf1 -all exp=why.test") ||
			SPF_response_result(response) != SPF_RESULT_FAIL ||
			!SPF_response_get_explanation(response))
		return 1;
	SPF_response_free(response);
	SPF_request_free(request);
	SPF_server_free(server);
	return 0;
}
