#include "spf_sys_config.h"
#include <netdb.h>
#include "spf.h"
#include "spf_dns_zone.h"

static int
check(SPF_request_t *request, const char *recipient,
		SPF_errcode_t expected, SPF_result_t result)
{
	SPF_response_t *response = NULL;
	SPF_errcode_t err = SPF_request_query_rcptto(request, &response, recipient);
	int failed = err != expected || !response ||
			SPF_response_result(response) != result;

	if (response)
		SPF_response_free(response);
	return failed;
}

int
main(void)
{
	SPF_server_t *server = SPF_server_new(SPF_DNS_ZONE, 0);
	SPF_request_t *request;
	int failed;

	if (!server)
		return 1;
	request = SPF_request_new(server);
	if (!request || SPF_request_set_ipv4_str(request, "192.0.2.1") ||
			SPF_request_set_env_from(request, "sender@example.test") ||
			SPF_dns_zone_add_str(server->resolver, "mail-2.test",
				ns_t_mx, NETDB_SUCCESS, "mx.test") ||
			SPF_dns_zone_add_str(server->resolver, "mx.test",
				ns_t_a, NETDB_SUCCESS, "192.0.2.1"))
		return 1;

	failed = check(request, "mail-2.test", SPF_E_SUCCESS, SPF_RESULT_PASS);
	failed |= check(request, "user+tag@mail-2.test", SPF_E_SUCCESS, SPF_RESULT_PASS);
	failed |= check(request, "user@", SPF_E_INVALID_CHAR, SPF_RESULT_PERMERROR);
	failed |= check(request, "user@mail.test/1", SPF_E_INVALID_CHAR, SPF_RESULT_PERMERROR);
	failed |= check(request, "mail.test +all", SPF_E_INVALID_CHAR, SPF_RESULT_PERMERROR);
	failed |= check(request, "%{d}", SPF_E_INVALID_CHAR, SPF_RESULT_PERMERROR);

	SPF_request_free(request);
	SPF_server_free(server);
	return failed;
}
