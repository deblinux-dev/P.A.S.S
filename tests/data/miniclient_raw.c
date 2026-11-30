/* miniclient_raw.c — совсем пустой клиент без drmgr: цена самого DR. */
#include "dr_api.h"

DR_EXPORT void dr_client_main(client_id_t id, int argc, const char *argv[])
{
    (void)id; (void)argc; (void)argv;
}
