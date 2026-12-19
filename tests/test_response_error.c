#include <assert.h>
#include <string.h>

#include "spf_sys_config.h"
#include "spf_response.h"

int
main(void)
{
	SPF_response_t *response = SPF_response_new(NULL);
	SPF_error_t *error;
	const char text[] = "record";

	assert(response != NULL);

	SPF_response_add_error_ptr(response, SPF_E_SYNTAX,
			text, text, "%05000d", 1);
	error = SPF_response_message(response, 0);
	assert(error != NULL && error->message != NULL);
	assert(strlen(error->message) == 4095);

	SPF_response_add_error_ptr(response, SPF_E_SYNTAX,
			text, text, "short");
	error = SPF_response_message(response, 1);
	assert(error != NULL && error->message != NULL);
	assert(strcmp(error->message, "short near 'record'") == 0);

	SPF_response_free(response);
	return 0;
}
