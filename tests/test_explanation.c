#include "spf_sys_config.h"
#include <netdb.h>
#include <string.h>
#include "spf.h"
#include "spf_dns_zone.h"

int
main(void)
{
	SPF_server_t *server = SPF_server_new(SPF_DNS_ZONE, 0);
	SPF_request_t *request;
	SPF_response_t *response;
	const char *exp, *comment;
	int sanitize;

	if (!server)
		return 1;
	request = SPF_request_new(server);
	if (!request || SPF_request_set_ipv4_str(request, "192.0.2.1") ||
			SPF_request_set_env_from(request, "sender@example.test") ||
			SPF_dns_zone_add_str(server->resolver, "why.test",
				ns_t_txt, NETDB_SUCCESS, "first\r\nsecond"))
		return 1;

	for (sanitize = 0; sanitize <= 1; sanitize++) {
		if (SPF_server_set_sanitize(server, sanitize) ||
				SPF_request_query_fallback(request, &response,
					"v=spf1 -all exp=why.test"))
			return 1;
		exp = SPF_response_get_explanation(response);
		comment = SPF_response_get_smtp_comment(response);
		if (!exp || strcmp(exp, "first??second") || !comment ||
				!strstr(comment, exp) || strpbrk(comment, "\r\n"))
			return 1;
		SPF_response_free(response);
	}

	SPF_request_free(request);
	SPF_server_free(server);
	return 0;
}
