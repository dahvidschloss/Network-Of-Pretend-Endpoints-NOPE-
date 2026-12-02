#include "lbr.h"
#include "lbr.pb-c.h"

#include <errno.h>
#include <fcntl.h>
#include <grpc/byte_buffer.h>
#include <grpc/byte_buffer_reader.h>
#include <grpc/grpc.h>
#include <grpc/grpc_security.h>
#include <grpc/slice.h>
#include <grpc/support/time.h>
#include <jansson.h>
#include <limits.h>
#include <openssl/sha.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile sig_atomic_t stopping_control;

static void control_stop(int signo)
{
    (void)signo;
    stopping_control = 1;
}

static gpr_timespec deadline_seconds(int seconds)
{
    return gpr_time_add(gpr_now(GPR_CLOCK_REALTIME), gpr_time_from_seconds(seconds, GPR_TIMESPAN));
}

static bool completed(grpc_completion_queue *cq, void *tag)
{
    grpc_event event = grpc_completion_queue_pluck(cq, tag, deadline_seconds(5), NULL);
    return event.type == GRPC_OP_COMPLETE && event.success;
}

static grpc_byte_buffer *message_buffer(const ProtobufCMessage *message)
{
    size_t length = protobuf_c_message_get_packed_size(message);
    if (length > LBR_CONFIG_MAX * 8u) return NULL;
    uint8_t *bytes = malloc(length ? length : 1);
    if (!bytes) return NULL;
    protobuf_c_message_pack(message, bytes);
    grpc_slice slice = grpc_slice_from_copied_buffer((const char *)bytes, length);
    grpc_byte_buffer *buffer = grpc_raw_byte_buffer_create(&slice, 1);
    grpc_slice_unref(slice);
    free(bytes);
    return buffer;
}

static bool config_revision(const char *path, char revision[SHA256_DIGEST_LENGTH * 2 + 1])
{
    FILE *file = fopen(path, "rb");
    if (!file) return false;
    uint8_t bytes[LBR_CONFIG_MAX + 1];
    size_t length = fread(bytes, 1, sizeof bytes, file);
    bool ok = !ferror(file) && feof(file) && length <= LBR_CONFIG_MAX;
    fclose(file);
    if (!ok) return false;
    uint8_t hash[SHA256_DIGEST_LENGTH];
    SHA256(bytes, length, hash);
    for (size_t i = 0; i < sizeof hash; ++i) snprintf(revision + i * 2, 3, "%02x", hash[i]);
    return true;
}

static char *read_config_text(const char *path)
{
    FILE *file = fopen(path, "rb");
    if (!file) return NULL;
    char *text = malloc(LBR_CONFIG_MAX + 1);
    if (!text) { fclose(file); return NULL; }
    size_t length = fread(text, 1, LBR_CONFIG_MAX + 1, file);
    bool ok = !ferror(file) && feof(file) && length > 0 && length <= LBR_CONFIG_MAX && memchr(text, 0, length) == NULL;
    fclose(file);
    if (!ok) { free(text); return NULL; }
    text[length] = '\0';
    return text;
}

static bool sync_parent(const char *path)
{
    char directory[PATH_MAX];
    if (strlen(path) >= sizeof directory) return false;
    strcpy(directory, path);
    char *slash = strrchr(directory, '/');
    if (!slash) return false;
    if (slash == directory) slash[1] = '\0';
    else *slash = '\0';
    int fd = open(directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return false;
    bool ok = fsync(fd) == 0;
    close(fd);
    return ok;
}

static bool write_all(int fd, const char *data, size_t length)
{
    while (length)
    {
        ssize_t written = write(fd, data, length);
        if (written <= 0) return false;
        data += written;
        length -= (size_t)written;
    }
    return true;
}

static bool write_atomic(const char *path, const char *data, size_t length, mode_t mode)
{
    char temporary[PATH_MAX];
    if (snprintf(temporary, sizeof temporary, "%s.tmp.XXXXXX", path) >= (int)sizeof temporary) return false;
    int fd = mkstemp(temporary);
    if (fd < 0) return false;
    bool ok = fchmod(fd, mode) == 0 && write_all(fd, data, length) && fsync(fd) == 0;
    if (close(fd) != 0) ok = false;
    if (ok) ok = rename(temporary, path) == 0 && sync_parent(path);
    if (!ok) unlink(temporary);
    return ok;
}

static bool validate_config(const char *path)
{
    struct lbr_population *population = calloc(1, sizeof *population);
    if (!population) return false;
    char error[160];
    bool ok = lbr_load(path, population, error, sizeof error);
    lbr_rdp_cleanup(population);
    free(population);
    if (!ok) fprintf(stderr, "management config: %s\n", error);
    return ok;
}

static char *inventory_json(const char *path)
{
    struct lbr_population *population = calloc(1, sizeof *population);
    if (!population) return NULL;
    char error[160];
    char *json = lbr_load(path, population, error, sizeof error) ? lbr_inventory_json(population) : NULL;
    lbr_rdp_cleanup(population);
    free(population);
    return json;
}

static bool load_enabled(const char *path, bool *enabled)
{
    FILE *file = fopen(path, "rb");
    if (!file) return errno == ENOENT;
    json_error_t error;
    json_t *state = json_loadf(file, JSON_REJECT_DUPLICATES, &error);
    fclose(file);
    json_t *value = json_object_get(state, "enabled");
    bool ok = json_is_boolean(value) && json_object_size(state) == 1;
    if (ok) *enabled = json_is_true(value);
    json_decref(state);
    return ok;
}

static bool save_enabled(const char *path, bool enabled)
{
    const char *body = enabled ? "{\"enabled\":true}\n" : "{\"enabled\":false}\n";
    return write_atomic(path, body, strlen(body), 0600);
}

static pid_t start_engine(const char *self, const char *config)
{
    int signal_pipe[2];
    if (pipe(signal_pipe) != 0) return -1;
    pid_t child = fork();
    if (child == 0)
    {
        close(signal_pipe[0]);
        if (prctl(PR_SET_PDEATHSIG, SIGTERM) != 0 || getppid() == 1) _exit(1);
        char fd_text[16];
        snprintf(fd_text, sizeof fd_text, "%d", signal_pipe[1]);
        if (setenv("LBR_READY_FD", fd_text, 1) != 0) _exit(1);
        execl(self, self, "--config", config, (char *)NULL);
        _exit(1);
    }
    close(signal_pipe[1]);
    if (child < 0) { close(signal_pipe[0]); return -1; }
    struct pollfd ready = {.fd = signal_pipe[0], .events = POLLIN};
    char mark = 0;
    bool bound = poll(&ready, 1, 3000) > 0 && (ready.revents & POLLIN) && read(signal_pipe[0], &mark, 1) == 1 && mark == 'R';
    close(signal_pipe[0]);
    if (bound) return child;
    kill(child, SIGTERM);
    waitpid(child, NULL, 0);
    return -1;
}

static void stop_engine(pid_t child)
{
    if (child <= 0) return;
    kill(child, SIGTERM);
    for (int i = 0; i < 30; ++i)
    {
        if (waitpid(child, NULL, WNOHANG) == child) return;
        usleep(100000);
    }
    kill(child, SIGKILL);
    waitpid(child, NULL, 0);
}

static grpc_status_code apply_config_update(const char *self, const char *config, pid_t *child, bool enabled, const char *desired, char applied[65], bool *rolled_back)
{
    size_t desired_length = strlen(desired);
    if (desired_length == 0 || desired_length > LBR_CONFIG_MAX) return GRPC_STATUS_INVALID_ARGUMENT;
    json_error_t error;
    json_t *parsed = json_loadb(desired, desired_length, JSON_REJECT_DUPLICATES, &error);
    bool object = json_is_object(parsed);
    json_decref(parsed);
    if (!object) return GRPC_STATUS_INVALID_ARGUMENT;
    char *original = read_config_text(config);
    struct stat info;
    if (!original || stat(config, &info) != 0 || !S_ISREG(info.st_mode)) 
    { 
        free(original);
        return GRPC_STATUS_INTERNAL;    
    }

    if (strcmp(original, desired) == 0) 
    { 
        free(original); 
        return GRPC_STATUS_OK; 
    }

    char temporary[PATH_MAX];
    if (snprintf(temporary, sizeof temporary, "%s.candidate.XXXXXX", config) >= (int)sizeof temporary)
    { 
        free(original); 
        return GRPC_STATUS_INVALID_ARGUMENT; 
    }

    int fd = mkstemp(temporary);
    if (fd < 0) 
    { 
        free(original); 
        return GRPC_STATUS_INTERNAL; 
    }

    bool written = fchmod(fd, info.st_mode & 0777) == 0 && write_all(fd, desired, desired_length) && fsync(fd) == 0;
    if (close(fd) != 0) written = false;
    if (!written) 
    { 
        unlink(temporary); 
        free(original); 
        return GRPC_STATUS_INTERNAL; 
    }

    if (!validate_config(temporary)) 
    { 
        unlink(temporary);
        free(original); 
        return GRPC_STATUS_INVALID_ARGUMENT; 
    }

    stop_engine(*child);
    *child = -1;
    bool installed = rename(temporary, config) == 0;
    if (installed) installed = sync_parent(config);
    if (!installed)
    {
        unlink(temporary);
        if (!write_atomic(config, original, strlen(original), info.st_mode & 0777))
        { 
            free(original); 
            return GRPC_STATUS_INTERNAL; 
        }

        if (enabled) *child = start_engine(self, config);
        *rolled_back = true;
        free(original);
        return *child > 0 || !enabled ? GRPC_STATUS_INTERNAL : GRPC_STATUS_UNAVAILABLE;
    }
    if (enabled)
    {
        *child = start_engine(self, config);
        if (*child <= 0)
        {
            if (!write_atomic(config, original, strlen(original), info.st_mode & 0777))
            { 
                free(original); 
                return GRPC_STATUS_INTERNAL; 
            }

            *child = start_engine(self, config);
            *rolled_back = true;
            free(original);
            return *child > 0 ? GRPC_STATUS_UNAVAILABLE : GRPC_STATUS_INTERNAL;
        }
    }

    free(original);
    if (!config_revision(config, applied)) return GRPC_STATUS_INTERNAL;
    return GRPC_STATUS_OK;
}

static bool send_status(grpc_completion_queue *cq, grpc_call *call, grpc_status_code status, const ProtobufCMessage *message)
{
    grpc_byte_buffer *payload = message ? message_buffer(message) : NULL;
    if (message && !payload) return false;
    grpc_op ops[3] = {{0}};
    ops[0].op = GRPC_OP_SEND_INITIAL_METADATA;
    ops[1].op = GRPC_OP_SEND_MESSAGE;
    ops[1].data.send_message.send_message = payload;
    ops[2].op = GRPC_OP_SEND_STATUS_FROM_SERVER;
    ops[2].data.send_status_from_server.status = status;
    size_t count = payload ? 3 : 1;
    if (!payload) 
    { 
        ops[0] = ops[0]; 
        ops[1] = ops[2]; 
        count = 2; 
    }

    bool ok = grpc_call_start_batch(call, ops, count, (void *)3, NULL) == GRPC_CALL_OK && completed(cq, (void *)3);
    if (payload) grpc_byte_buffer_destroy(payload);
    return ok;
}

static bool serve_one(grpc_completion_queue *cq, grpc_call *call, grpc_call_details *details, const char *self, const char *config, const char *state_path, pid_t *child, bool *enabled, char applied[65])
{
    grpc_byte_buffer *request = NULL;
    grpc_op recv = {0};
    recv.op = GRPC_OP_RECV_MESSAGE;
    recv.data.recv_message.recv_message = &request;
    if (grpc_call_start_batch(call, &recv, 1, (void *)2, NULL) != GRPC_CALL_OK || !completed(cq, (void *)2)) return false;
    grpc_slice body = grpc_empty_slice();
    if (request)
    {
        grpc_byte_buffer_reader reader;
        if (!grpc_byte_buffer_reader_init(&reader, request)) 
        { 
            grpc_byte_buffer_destroy(request); 
            return false; 
        }

        body = grpc_byte_buffer_reader_readall(&reader);
        grpc_byte_buffer_reader_destroy(&reader);
    }
    size_t request_length = GRPC_SLICE_LENGTH(body);
    if (request) grpc_byte_buffer_destroy(request);

    static const char health_method[] = "/lbr.v1.Control/Health";
    static const char enabled_method[] = "/lbr.v1.Control/SetEnabled";
    static const char inventory_method[] = "/lbr.v1.Control/Inventory";
    static const char config_method[] = "/lbr.v1.Control/GetConfig";
    static const char apply_method[] = "/lbr.v1.Control/ApplyConfig";
    bool health_call = GRPC_SLICE_LENGTH(details->method) == sizeof health_method - 1 &&
                       memcmp(GRPC_SLICE_START_PTR(details->method), health_method, sizeof health_method - 1) == 0;
    bool enabled_call = GRPC_SLICE_LENGTH(details->method) == sizeof enabled_method - 1 &&
                        memcmp(GRPC_SLICE_START_PTR(details->method), enabled_method, sizeof enabled_method - 1) == 0;
    bool inventory_call = GRPC_SLICE_LENGTH(details->method) == sizeof inventory_method - 1 &&
                          memcmp(GRPC_SLICE_START_PTR(details->method), inventory_method, sizeof inventory_method - 1) == 0;
    bool config_call = GRPC_SLICE_LENGTH(details->method) == sizeof config_method - 1 &&
                       memcmp(GRPC_SLICE_START_PTR(details->method), config_method, sizeof config_method - 1) == 0;
    bool apply_call = GRPC_SLICE_LENGTH(details->method) == sizeof apply_method - 1 &&
                      memcmp(GRPC_SLICE_START_PTR(details->method), apply_method, sizeof apply_method - 1) == 0;
    grpc_status_code status = GRPC_STATUS_OK;
    Lbr__V1__SetEnabledRequest *change = NULL;
    Lbr__V1__ApplyConfigRequest *update = NULL;

    if (!health_call && !enabled_call && !inventory_call && !config_call && !apply_call) status = GRPC_STATUS_UNIMPLEMENTED;
    else if (request_length > LBR_CONFIG_MAX + 256u || (!enabled_call && !apply_call && request_length != 0)) status = GRPC_STATUS_INVALID_ARGUMENT;
    else if (enabled_call)
    {
        change = lbr__v1__set_enabled_request__unpack(NULL, request_length, GRPC_SLICE_START_PTR(body));
        if (!change || !change->expected_revision || strlen(change->expected_revision) != SHA256_DIGEST_LENGTH * 2) status = GRPC_STATUS_INVALID_ARGUMENT;
    }
    else if (apply_call)
    {
        update = lbr__v1__apply_config_request__unpack(NULL, request_length, GRPC_SLICE_START_PTR(body));
        if (!update || !update->expected_revision || strlen(update->expected_revision) != SHA256_DIGEST_LENGTH * 2 || !update->json)
            status = GRPC_STATUS_INVALID_ARGUMENT;
    }
    grpc_slice_unref(body);
    if (*child > 0 && waitpid(*child, NULL, WNOHANG) == *child) *child = -1;
    char revision[SHA256_DIGEST_LENGTH * 2 + 1];
    if (!config_revision(config, revision)) status = GRPC_STATUS_INTERNAL;
    bool rolled_back = false;

    if (status == GRPC_STATUS_OK && apply_call)
    {
        if (strcmp(update->expected_revision, revision) != 0) status = GRPC_STATUS_ABORTED;
        else status = apply_config_update(self, config, child, *enabled, update->json, applied, &rolled_back);
        if (status == GRPC_STATUS_OK || rolled_back) (void)config_revision(config, revision);
    }

    if (status == GRPC_STATUS_OK && enabled_call)
    {
        if (strcmp(change->expected_revision, revision) != 0) status = GRPC_STATUS_ABORTED;
        else if (change->enabled && *child <= 0)
        {
            pid_t started = start_engine(self, config);
            if (started < 0) status = GRPC_STATUS_UNAVAILABLE;
            else if (!save_enabled(state_path, true)) 
            { 
                stop_engine(started); 
                status = GRPC_STATUS_INTERNAL; 
            }
            else 
            { 
                *child = started; 
                *enabled = true; 
            }
        }
        else if (!change->enabled && (*enabled || *child > 0))
        {
            if (!save_enabled(state_path, false)) status = GRPC_STATUS_INTERNAL;
            else 
            { 
                *enabled = false; 
                stop_engine(*child); 
                *child = -1; 
            }
        }
        else if (change->enabled && !*enabled)
        {
            if (!save_enabled(state_path, true)) status = GRPC_STATUS_INTERNAL;
            else *enabled = true;
        }
    }
    if (change) lbr__v1__set_enabled_request__free_unpacked(change, NULL);
    if (update) lbr__v1__apply_config_request__free_unpacked(update, NULL);
    if (status != GRPC_STATUS_OK && !rolled_back) return send_status(cq, call, status, NULL);
    
    if (inventory_call)
    {
        char *json = inventory_json(config);
        if (!json) return send_status(cq, call, GRPC_STATUS_INTERNAL, NULL);
        Lbr__V1__InventoryReply inventory = LBR__V1__INVENTORY_REPLY__INIT;
        inventory.json = json;
        bool ok = send_status(cq, call, GRPC_STATUS_OK, &inventory.base);
        free(json);
        return ok;
    }
    if (config_call)
    {
        char *json = read_config_text(config);
        if (!json) return send_status(cq, call, GRPC_STATUS_INTERNAL, NULL);
        Lbr__V1__ConfigReply current = LBR__V1__CONFIG_REPLY__INIT;
        current.revision = revision;
        current.json = json;
        bool ok = send_status(cq, call, GRPC_STATUS_OK, &current.base);
        free(json);
        return ok;
    }
    Lbr__V1__HealthReply health = LBR__V1__HEALTH_REPLY__INIT;
    health.api_version = 1;
    health.revision = revision;
    health.applied_revision = *child > 0 ? (char *)applied : "";
    health.enabled = *enabled;
    health.runtime_active = *child > 0;
    health.ready = *child > 0;
    if (health_call) return send_status(cq, call, GRPC_STATUS_OK, &health.base);
    Lbr__V1__OperationReply operation = LBR__V1__OPERATION_REPLY__INIT;
    operation.health = &health;
    operation.rolled_back = rolled_back;
    return send_status(cq, call, status, &operation.base);
}

static int run_server(const char *self, const char *config, const char *socket_path)
{
    if (strlen(socket_path) > 90 || socket_path[0] != '/' || !validate_config(config)) return 2;
    char state_path[PATH_MAX];
    if (snprintf(state_path, sizeof state_path, "%s.state", config) >= (int)sizeof state_path) return 2;
    bool enabled = true;
    if (!load_enabled(state_path, &enabled)) return 2;
    char applied[SHA256_DIGEST_LENGTH * 2 + 1];
    if (!config_revision(config, applied)) return 2;
    pid_t child = enabled ? start_engine(self, config) : -1;
    if (enabled && child < 0) 
    { 
        fprintf(stderr, "packet engine did not become ready\n"); 
        return 1; 
    }
    
    struct sigaction action = {.sa_handler = control_stop};
    sigemptyset(&action.sa_mask);
    sigaction(SIGTERM, &action, NULL);
    sigaction(SIGINT, &action, NULL);
    umask(0077);
    
    struct stat old;
    if (lstat(socket_path, &old) == 0 && !S_ISSOCK(old.st_mode)) 
    { 
        stop_engine(child);
        return 2; 
    }
    
    if (unlink(socket_path) != 0 && errno != ENOENT) 
    { 
        stop_engine(child); 
        return 1; 
    }

    grpc_init();
    grpc_completion_queue *cq = grpc_completion_queue_create_for_pluck(NULL);
    grpc_server *server = grpc_server_create(NULL, NULL);
    grpc_server_register_completion_queue(server, cq, NULL);
    grpc_server_credentials *creds = grpc_insecure_server_credentials_create();
    char address[PATH_MAX + 6];
    snprintf(address, sizeof address, "unix:%s", socket_path);
    
    int port = grpc_server_add_http2_port(server, address, creds);
    grpc_server_credentials_release(creds);
    if (!port) 
    { 
        fprintf(stderr, "cannot bind management socket\n"); 
        stop_engine(child); 
        return 1; 
    }
    
    grpc_server_start(server);
    if (chmod(socket_path, 0600) != 0) 
    { 
        stop_engine(child); 
        return 1; 
    }

    bool request_pending = false;
    while (!stopping_control)
    {
        grpc_call *call = NULL;
        grpc_call_details details;
        grpc_metadata_array incoming;
        grpc_call_details_init(&details);
        grpc_metadata_array_init(&incoming);
        if (grpc_server_request_call(server, &call, &details, &incoming, cq, cq, (void *)1) != GRPC_CALL_OK) break;
        request_pending = true;
        
        grpc_event event;
        do 
        { 
            event = grpc_completion_queue_pluck(cq, (void *)1, deadline_seconds(1), NULL); 
        } while (event.type == GRPC_QUEUE_TIMEOUT && !stopping_control);
        if (event.type == GRPC_OP_COMPLETE) request_pending = false;
        if (event.type == GRPC_OP_COMPLETE && event.success)
        {
            (void)serve_one(cq, call, &details, self, config, state_path, &child, &enabled, applied);
            grpc_call_unref(call);
        }
        grpc_call_details_destroy(&details);
        grpc_metadata_array_destroy(&incoming);
    }
    grpc_server_shutdown_and_notify(server, cq, (void *)4);
    if (request_pending) (void)grpc_completion_queue_pluck(cq, (void *)1, deadline_seconds(5), NULL);
    (void)completed(cq, (void *)4);
    grpc_server_destroy(server);
    grpc_completion_queue_shutdown(cq);
    grpc_completion_queue_destroy(cq);
    grpc_shutdown();
    unlink(socket_path);
    stop_engine(child);
    return 0;
}

static int control_client(const char *socket_path, const char *revision, int action, const char *desired_path)
{
    if (socket_path[0] != '/' || strlen(socket_path) > 90) return 2;
    char *desired_text = action == 4 ? read_config_text(desired_path) : NULL;
    if (action == 4 && !desired_text) return 2;
    grpc_init();
    grpc_completion_queue *cq = grpc_completion_queue_create_for_pluck(NULL);
    grpc_channel_credentials *creds = grpc_insecure_credentials_create();
    char address[PATH_MAX + 6];
    snprintf(address, sizeof address, "unix:%s", socket_path);
    grpc_channel *channel = grpc_channel_create(address, creds, NULL);
    grpc_channel_credentials_release(creds);
    
    const char *method_name = action == 2 ? "/lbr.v1.Control/Inventory" :
                              action == 3 ? "/lbr.v1.Control/GetConfig" :
                              action == 4 ? "/lbr.v1.Control/ApplyConfig" :
                              action < 0 ? "/lbr.v1.Control/Health" : "/lbr.v1.Control/SetEnabled";
    grpc_slice method = grpc_slice_from_static_string(method_name);
    
    grpc_call *call = grpc_channel_create_call(channel, NULL, 0, cq, method, NULL, deadline_seconds(5), NULL);
    if (!call) 
    { 
        free(desired_text); 
        grpc_channel_destroy(channel); 
        grpc_completion_queue_shutdown(cq); 
        grpc_completion_queue_destroy(cq); 
        grpc_shutdown(); 
        return 1; 
    }
    
    Lbr__V1__Empty empty = LBR__V1__EMPTY__INIT;
    Lbr__V1__SetEnabledRequest change = LBR__V1__SET_ENABLED_REQUEST__INIT;
    change.expected_revision = (char *)(revision ? revision : "");
    change.enabled = action == 1;
    Lbr__V1__ApplyConfigRequest update = LBR__V1__APPLY_CONFIG_REQUEST__INIT;
    update.expected_revision = change.expected_revision;
    update.json = desired_text;
    
    const ProtobufCMessage *outgoing = action == 4 ? &update.base : action < 0 || action >= 2 ? &empty.base : &change.base;
    grpc_byte_buffer *request = message_buffer(outgoing);
    free(desired_text);
    grpc_byte_buffer *response = NULL;
    grpc_metadata_array initial, trailing;
    grpc_metadata_array_init(&initial);
    grpc_metadata_array_init(&trailing);
    grpc_status_code status = GRPC_STATUS_UNKNOWN;
    grpc_slice details = grpc_empty_slice();
    
    grpc_op ops[6] = {{0}};
    ops[0].op = GRPC_OP_SEND_INITIAL_METADATA;
    ops[1].op = GRPC_OP_SEND_MESSAGE;
    ops[1].data.send_message.send_message = request;
    ops[2].op = GRPC_OP_SEND_CLOSE_FROM_CLIENT;
    ops[3].op = GRPC_OP_RECV_INITIAL_METADATA;
    ops[3].data.recv_initial_metadata.recv_initial_metadata = &initial;
    ops[4].op = GRPC_OP_RECV_MESSAGE;
    ops[4].data.recv_message.recv_message = &response;
    ops[5].op = GRPC_OP_RECV_STATUS_ON_CLIENT;
    ops[5].data.recv_status_on_client.trailing_metadata = &trailing;
    ops[5].data.recv_status_on_client.status = &status;
    ops[5].data.recv_status_on_client.status_details = &details;
    
    bool ok = request && grpc_call_start_batch(call, ops, 6, (void *)1, NULL) == GRPC_CALL_OK && completed(cq, (void *)1) && (status == GRPC_STATUS_OK || (action == 4 && status == GRPC_STATUS_UNAVAILABLE)) && response;
    if (ok)
    {
        grpc_byte_buffer_reader reader;
        ok = grpc_byte_buffer_reader_init(&reader, response);
        if (ok)
        {
            grpc_slice payload = grpc_byte_buffer_reader_readall(&reader);
            //short explain if statment
            if (action == 2)
            {
                Lbr__V1__InventoryReply *inventory = lbr__v1__inventory_reply__unpack(NULL, GRPC_SLICE_LENGTH(payload), GRPC_SLICE_START_PTR(payload));
                ok = inventory && inventory->json;
                if (ok) puts(inventory->json);
                if (inventory) lbr__v1__inventory_reply__free_unpacked(inventory, NULL);
            }
            //short explain if statment
            else if (action == 3)
            {
                Lbr__V1__ConfigReply *config = lbr__v1__config_reply__unpack(NULL, GRPC_SLICE_LENGTH(payload), GRPC_SLICE_START_PTR(payload));

                ok = config && config->revision && config->json;
                if (ok) printf("{\"revision\":\"%s\",\"config\":%s}\n", config->revision, config->json);

                if (config) lbr__v1__config_reply__free_unpacked(config, NULL);
            }
            //short explain if statment
            else
            {
                Lbr__V1__OperationReply *operation = NULL;
                Lbr__V1__HealthReply *health = NULL;
                if (action < 0) health = lbr__v1__health_reply__unpack(NULL, GRPC_SLICE_LENGTH(payload), GRPC_SLICE_START_PTR(payload));
                else
                {
                    operation = lbr__v1__operation_reply__unpack(NULL, GRPC_SLICE_LENGTH(payload), GRPC_SLICE_START_PTR(payload));
                    if (operation) health = operation->health;
                }
                
                ok = health && health->api_version == 1;
                if (ok) printf("{\"api_version\":1,\"revision\":\"%s\",\"applied_revision\":\"%s\",\"enabled\":%s,\"runtime_active\":%s,\"ready\":%s,\"rolled_back\":%s}\n",
                               health->revision, health->applied_revision, health->enabled ? "true" : "false",
                               health->runtime_active ? "true" : "false", health->ready ? "true" : "false",
                               operation && operation->rolled_back ? "true" : "false");

                if (operation) lbr__v1__operation_reply__free_unpacked(operation, NULL);
                else if (health) lbr__v1__health_reply__free_unpacked(health, NULL);
            }
            grpc_slice_unref(payload);
            grpc_byte_buffer_reader_destroy(&reader);
        }
    }

    if (!ok) fprintf(stderr, "control RPC failed: gRPC status %d\n", status);

    if (response) grpc_byte_buffer_destroy(response);

    if (request) grpc_byte_buffer_destroy(request);

    grpc_slice_unref(details);
    grpc_metadata_array_destroy(&initial);
    grpc_metadata_array_destroy(&trailing);
    grpc_call_unref(call);
    grpc_channel_destroy(channel);
    grpc_completion_queue_shutdown(cq);
    grpc_completion_queue_destroy(cq);
    grpc_shutdown();

    return ok && status == GRPC_STATUS_OK ? 0 : 1;
}

int lbr_control_main(int argc, char **argv)
{
    if (argc == 6 && strcmp(argv[1], "--serve") == 0 && strcmp(argv[2], "--config") == 0 && strcmp(argv[4], "--socket") == 0)
        return run_server(argv[0], argv[3], argv[5]);
    if (argc == 5 && strcmp(argv[1], "ctl") == 0 && strcmp(argv[2], "health") == 0 && strcmp(argv[3], "--socket") == 0)
        return control_client(argv[4], NULL, -1, NULL);

    if (argc == 5 && strcmp(argv[1], "ctl") == 0 && strcmp(argv[3], "--socket") == 0)
    {
        if (strcmp(argv[2], "inventory") == 0) return control_client(argv[4], NULL, 2, NULL);
        if (strcmp(argv[2], "get-config") == 0) return control_client(argv[4], NULL, 3, NULL);
    }
    
    if (argc == 7 && strcmp(argv[1], "ctl") == 0 && strcmp(argv[3], "--revision") == 0 && strcmp(argv[5], "--socket") == 0)
    {
        if (strcmp(argv[2], "enable") == 0) return control_client(argv[6], argv[4], 1, NULL);
        if (strcmp(argv[2], "disable") == 0) return control_client(argv[6], argv[4], 0, NULL);
    }
    
    if (argc == 8 && strcmp(argv[1], "ctl") == 0 && strcmp(argv[2], "apply") == 0 && strcmp(argv[4], "--revision") == 0 && strcmp(argv[6], "--socket") == 0)
        return control_client(argv[7], argv[5], 4, argv[3]);
    fprintf(stderr, "usage: lbr --serve --config FILE --socket PATH | lbr ctl health|inventory|get-config --socket PATH | lbr ctl enable|disable --revision HASH --socket PATH | lbr ctl apply FILE --revision HASH --socket PATH\n");
    return 2;
}
