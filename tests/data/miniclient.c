/* miniclient.c — диагностический клиент: пустые события, те же
 * расширения (drmgr+drwrap). Замер цены самой машинерии. */
#include "dr_api.h"
#include "drmgr.h"
#include "drwrap.h"

static dr_emit_flags_t empty_bb(void *dc, void *tag, instrlist_t *bb,
                                bool for_trace, bool translating)
{
    (void)dc; (void)tag; (void)bb; (void)for_trace; (void)translating;
    return DR_EMIT_DEFAULT;
}

static void empty_thread(void *dc) { (void)dc; }

DR_EXPORT void dr_client_main(client_id_t id, int argc, const char *argv[])
{
    (void)id; (void)argc; (void)argv;
    drmgr_init();
    drwrap_init();
    drmgr_register_bb_app2app_event(empty_bb, NULL);
    drmgr_register_thread_init_event(empty_thread);
    drmgr_register_thread_exit_event(empty_thread);
}
