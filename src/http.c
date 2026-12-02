#include "lbr.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#define LBR_HTTP_LINE_MAX 512u
#define LBR_HTTP_METHOD_MAX 16u
#define LBR_HTTP_TARGET_MAX 256u

struct http_request
{
    const char *method;
    size_t method_len;
    const char *target;
    size_t target_len;
    size_t header_len;
    size_t body_len;
    bool transfer_encoding;
};

static const char hp_body[] =
    "<html><head><title>HP LaserJet 1320</title></head><body>HP LaserJet 1320</body></html>\r\n";

static const char iis10_root_body[] =
    "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Strict//EN\" \"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd\">\r\n"
    "<html xmlns=\"http://www.w3.org/1999/xhtml\">\r\n"
    "<head>\r\n"
    "<meta http-equiv=\"Content-Type\" content=\"text/html; charset=iso-8859-1\" />\r\n"
    "<title>IIS Windows</title>\r\n"
    "<style type=\"text/css\">\r\n"
    "<!--\r\n"
    "body {\r\n"
    "\tcolor:#000000;\r\n"
    "\tbackground-color:#0072C6;\r\n"
    "\tmargin:0;\r\n"
    "}\r\n"
    "\r\n"
    "#container {\r\n"
    "\tmargin-left:auto;\r\n"
    "\tmargin-right:auto;\r\n"
    "\ttext-align:center;\r\n"
    "\t}\r\n"
    "\r\n"
    "a img {\r\n"
    "\tborder:none;\r\n"
    "}\r\n"
    "\r\n"
    "-->\r\n"
    "</style>\r\n"
    "</head>\r\n"
    "<body>\r\n"
    "<div id=\"container\">\r\n"
    "<a href=\"http://go.microsoft.com/fwlink/?linkid=66138&amp;clcid=0x409\"><img src=\"iisstart.png\" alt=\"IIS\" width=\"960\" height=\"600\" /></a>\r\n"
    "</div>\r\n"
    "</body>\r\n"
    "</html>";

_Static_assert(sizeof hp_body - 1 == 88, "HP LaserJet 1320 body must remain 88 bytes");
_Static_assert(sizeof iis10_root_body - 1 == 696, "IIS 10 root body must match 696-byte reference");

static const char iis10_400_body[] =
    "<!DOCTYPE html><html><head><title>Bad Request</title></head>"
    "<body><h2>Bad Request - Invalid Verb or Header</h2></body></html>\r\n";

static const char iis10_404_body[] =
    "<!DOCTYPE html><html><head><title>404 - File or directory not found.</title></head>"
    "<body><h1>Server Error</h1><h2>404 - File or directory not found.</h2></body></html>\r\n";

static const char iis10_405_body[] =
    "<!DOCTYPE html><html><head><title>405 - HTTP verb used to access this page is not allowed.</title></head>"
    "<body><h1>Server Error</h1><h2>405 - HTTP verb used to access this page is not allowed.</h2></body></html>\r\n";

//<CAN THIS MOVE TO LBR.H?>
static bool is_tchar(uint8_t c)
{
    if (isalnum(c)) return true;
    return strchr("!#$%&'*+-.^_`|~", c) != NULL;
}

//short explain func
static bool slice_eq(const char *ptr, size_t len, const char *lit)
{
    size_t lit_len = strlen(lit);
    return len == lit_len && memcmp(ptr, lit, len) == 0;
}

//short explain func
static bool slice_ieq(const char *ptr, size_t len, const char *lit)
{
    size_t lit_len = strlen(lit);
    if (len != lit_len) return false;
    for (size_t i = 0; i < len; ++i)
        if (tolower((unsigned char)ptr[i]) != tolower((unsigned char)lit[i])) return false;
    return true;
}

// Locate the CRLFCRLF header terminator while rejecting binary bytes, bare CR/LF, and oversized lines.
static bool find_header_end(const uint8_t *in, size_t in_len, size_t *first_crlf, size_t *hdr_end, bool *malformed)
{
    *first_crlf = SIZE_MAX;
    *hdr_end = 0;
    *malformed = false;
    if (in_len > LBR_TCP_REQUEST_MAX) { *malformed = true; return false; }

    for (size_t i = 0; i < in_len; ++i)
    {
        uint8_t c = in[i];
        if (c == 0 || c == 0x7fu || (c < 0x20u && c != '\r' && c != '\n' && c != '\t'))
        {
            *malformed = true;
            return false;
        }
        
        if (c == '\n' && (i == 0 || in[i - 1] != '\r')) 
        { 
            *malformed = true; 
            return false; 
        }
        
        if (c == '\r' && i + 1 < in_len && in[i + 1] != '\n') 
        { 
            *malformed = true; 
            return false; 
        }

        if (*first_crlf == SIZE_MAX && c == '\n')
        {
            *first_crlf = i - 1;
            
            if (*first_crlf == 0) 
            { *malformed = true; 
                return false; 
            }
        }

        if (*first_crlf == SIZE_MAX && i >= LBR_HTTP_LINE_MAX) 
        { 
            *malformed = true; 
            return false; 
        }

        if (i >= 3 && memcmp(in + i - 3, "\r\n\r\n", 4) == 0)
        {
            *hdr_end = i + 1;
            return true;
        }
    }

    if (in_len >= LBR_TCP_REQUEST_MAX) *malformed = true;
    return false;
}

// Inspect completed header lines for bounded Content-Length or unsupported Transfer-Encoding.
static bool scan_header_framing(const uint8_t *in, size_t first_crlf, size_t hdr_end, size_t *body_len, bool *transfer_encoding, bool *syntax_ok)
{
    *body_len = 0;
    *transfer_encoding = false;
    *syntax_ok = true;
    bool seen_length = false;

    size_t pos = first_crlf + 2;
    while (pos < hdr_end - 2)
    {
        size_t line_end = pos;
        while (line_end + 1 < hdr_end && !(in[line_end] == '\r' && in[line_end + 1] == '\n')) ++line_end;

        if (line_end + 1 >= hdr_end) return false;

        const uint8_t *colon = memchr(in + pos, ':', line_end - pos);
        if (!colon || colon == in + pos)
        {
            *syntax_ok = false;
            pos = line_end + 2;
            continue;
        }

        size_t name_len = (size_t)(colon - (in + pos));
        for (size_t i = 0; i < name_len; ++i)
            if (!is_tchar(in[pos + i])) *syntax_ok = false;

        const char *name = (const char *)(in + pos);
        size_t val_start = (size_t)(colon - in) + 1;
        size_t val_end = line_end;

        while (val_start < val_end && (in[val_start] == ' ' || in[val_start] == '\t')) ++val_start;

        while (val_end > val_start && (in[val_end - 1] == ' ' || in[val_end - 1] == '\t')) --val_end;

        if (slice_ieq(name, name_len, "Content-Length"))
        {
            if (val_start == val_end) return false;
            
            size_t parsed = 0;
            for (size_t i = val_start; i < val_end; ++i)
            {
                if (!isdigit(in[i])) return false;

                parsed = parsed * 10u + (size_t)(in[i] - '0');
                if (parsed > LBR_TCP_REQUEST_MAX - hdr_end) return false;
            }

            if (seen_length && parsed != *body_len) return false;
            seen_length = true;
            *body_len = parsed;
        }
        else if (slice_ieq(name, name_len, "Transfer-Encoding"))
        {
            *transfer_encoding = true;
        }

        pos = line_end + 2;
    }

    return true;
}

// Frame bounded HTTP/1.x requests across fragmented TCP segments.
size_t lbr_http_frame_length(const uint8_t *in, size_t in_len)
{
    size_t first_crlf = SIZE_MAX, hdr_end = 0;
    bool malformed = false;
    if (!find_header_end(in, in_len, &first_crlf, &hdr_end, &malformed)) return malformed ? SIZE_MAX : 0;

    size_t body_len = 0;
    bool transfer_encoding = false, syntax_ok = true;
    if (!scan_header_framing(in, first_crlf, hdr_end, &body_len, &transfer_encoding, &syntax_ok)) return SIZE_MAX;
    
    if (transfer_encoding && in_len > hdr_end) return SIZE_MAX;

    size_t total = hdr_end + body_len;
    if (total < 4u || total > LBR_TCP_REQUEST_MAX || in_len > total) return SIZE_MAX;

    return total;
}

static bool parse_request(const uint8_t *in, size_t in_len, struct http_request *req)
{
    size_t first_crlf = SIZE_MAX, hdr_end = 0;
    bool malformed = false;
    if (!find_header_end(in, in_len, &first_crlf, &hdr_end, &malformed)) return false;

    size_t body_len = 0;
    bool transfer_encoding = false, syntax_ok = true;
    if (!scan_header_framing(in, first_crlf, hdr_end, &body_len, &transfer_encoding, &syntax_ok)) return false;

    if (!syntax_ok || transfer_encoding || hdr_end + body_len != in_len) return false;

    const char *line = (const char *)in;
    const char *sp1 = memchr(line, ' ', first_crlf);
    if (!sp1 || sp1 == line) return false;

    size_t method_len = (size_t)(sp1 - line);
    if (method_len > LBR_HTTP_METHOD_MAX || !isupper((unsigned char)line[0])) return false;
    
    for (size_t i = 0; i < method_len; ++i)
    {
        unsigned char c = (unsigned char)line[i];
        if (!isupper(c) && c != '-') return false;
    }

    size_t after_sp1 = (size_t)(sp1 - line) + 1;
    if (after_sp1 >= first_crlf) return false;

    const char *sp2 = memchr(line + after_sp1, ' ', first_crlf - after_sp1);
    if (!sp2 || sp2 == line + after_sp1) return false;

    const char *target = line + after_sp1;
    size_t target_len = (size_t)(sp2 - target);
    if (target_len > LBR_HTTP_TARGET_MAX) return false;

    for (size_t i = 0; i < target_len; ++i)
    {
        unsigned char c = (unsigned char)target[i];
        if (c <= 0x20u || c >= 0x7fu) return false;
    }
    
    bool asterisk_options = slice_eq(line, method_len, "OPTIONS") && slice_eq(target, target_len, "*");
    if (target[0] != '/' && !asterisk_options) return false;

    const char *version = sp2 + 1;
    size_t version_len = first_crlf - (size_t)(version - line);
    if (!slice_eq(version, version_len, "HTTP/1.0") && !slice_eq(version, version_len, "HTTP/1.1")) return false;

    *req = (struct http_request){
        .method = line,
        .method_len = method_len,
        .target = target,
        .target_len = target_len,
        .header_len = hdr_end,
        .body_len = body_len,
        .transfer_encoding = false
    };
    return true;
}

// Write a bounded single-segment HTTP/1.1 response with accurate Content-Length and clean close.
static size_t write_http_response(uint8_t *out, size_t cap, const char *status, const char *headers, const uint8_t *body, size_t body_len, bool head_only, bool *close_after)
{
    int n = snprintf((char *)out, cap, "HTTP/1.1 %s\r\n%sContent-Length: %zu\r\nConnection: close\r\n\r\n", status, headers ? headers : "", body_len);
    if (n < 0 || (size_t)n >= cap) return 0;

    size_t total = (size_t)n;
    if (!head_only && body_len > 0)
    {
        if (body_len > cap - total) return 0;
        memcpy(out + total, body, body_len);
        total += body_len;
    }

    *close_after = true;
    return total;
}

//<would this be better suited for LBR.h?>
static void format_gmt_date(char out[48])
{
    static const char *const wday[7] = {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
    static const char *const mon[12] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    time_t now = time(NULL);
    struct tm gmt;
    
    if (!gmtime_r(&now, &gmt) || gmt.tm_wday < 0 || gmt.tm_wday > 6 || gmt.tm_mon < 0 || gmt.tm_mon > 11)
    {
        snprintf(out, 48, "Date: Tue, 01 Dec 2026 00:00:00 GMT\r\n");
        return;
    }

    snprintf(out, 48, "Date: %s, %02d %s %04d %02d:%02d:%02d GMT\r\n", wday[gmt.tm_wday], gmt.tm_mday, mon[gmt.tm_mon], gmt.tm_year + 1900, gmt.tm_hour, gmt.tm_min, gmt.tm_sec);
}

static bool is_iis_root_target(const char *target, size_t target_len)
{
    const char *query = memchr(target, '?', target_len);
    size_t path_len = query ? (size_t)(query - target) : target_len;
    return slice_eq(target, path_len, "/") || slice_eq(target, path_len, "/iisstart.htm");
}

size_t lbr_hp_http_response(const uint8_t *in, size_t in_len, uint8_t *out, size_t cap, bool *close_after)
{
    struct http_request req;
    if (!parse_request(in, in_len, &req))
    {
        *close_after = true;
        return 0;
    }

    bool is_get = slice_eq(req.method, req.method_len, "GET");
    bool is_head = slice_eq(req.method, req.method_len, "HEAD");
    if (!is_get && !is_head)
    {
        *close_after = true;
        return 0;
    }

    return write_http_response(out, cap, "200 OK", "Server: HP LaserJet 1320\r\nContent-Type: text/html\r\n", (const uint8_t *)hp_body, sizeof hp_body - 1, is_head, close_after);
}

size_t lbr_iis10_http_response(const uint8_t *in, size_t in_len, uint8_t *out, size_t cap, bool *close_after)
{
    char date_line[48], headers[320];
    format_gmt_date(date_line);

    struct http_request req;
    if (!parse_request(in, in_len, &req))
    {
        snprintf(headers, sizeof headers, "Content-Type: text/html\r\nServer: Microsoft-IIS/10.0\r\n%s", date_line);
        return write_http_response(out, cap, "400 Bad Request", headers, (const uint8_t *)iis10_400_body, sizeof iis10_400_body - 1, false, close_after);
    }

    if (slice_eq(req.method, req.method_len, "OPTIONS"))
    {
        snprintf(headers, sizeof headers,
                 "Allow: OPTIONS, TRACE, GET, HEAD, POST\r\n"
                 "Server: Microsoft-IIS/10.0\r\n"
                 "Public: OPTIONS, TRACE, GET, HEAD, POST\r\n"
                 "%s",
                 date_line);

        return write_http_response(out, cap, "200 OK", headers, NULL, 0, true, close_after);
    }

    // Echo bounded request headers on TRACE so direct probes and script retests observe TRACE as available.
    if (slice_eq(req.method, req.method_len, "TRACE"))
    {
        if (req.body_len == 0)
        {
            snprintf(headers, sizeof headers, "Content-Type: message/http\r\nServer: Microsoft-IIS/10.0\r\n%s", date_line);
            size_t n = write_http_response(out, cap, "200 OK", headers, in, req.header_len, false, close_after);
            if (n > 0) return n;
        }
        snprintf(headers, sizeof headers, "Content-Type: text/html\r\nServer: Microsoft-IIS/10.0\r\n%s", date_line);

        return write_http_response(out, cap, "400 Bad Request", headers, (const uint8_t *)iis10_400_body, sizeof iis10_400_body - 1, false, close_after);
    }

    bool is_get = slice_eq(req.method, req.method_len, "GET");
    bool is_head = slice_eq(req.method, req.method_len, "HEAD");
    if (is_get || is_head)
    {
        if (is_iis_root_target(req.target, req.target_len))
        {
            snprintf(headers, sizeof headers,
                     "Content-Type: text/html\r\n"
                     "Last-Modified: Tue, 01 Dec 2026 20:33:12 GMT\r\n"
                     "Accept-Ranges: bytes\r\n"
                     "ETag: \"ecfd422fd381dd1:0\"\r\n"
                     "Server: Microsoft-IIS/10.0\r\n"
                     "%s",
                     date_line);

            return write_http_response(out, cap, "200 OK", headers, (const uint8_t *)iis10_root_body, sizeof iis10_root_body - 1, is_head, close_after);
        }

        snprintf(headers, sizeof headers, "Content-Type: text/html\r\nServer: Microsoft-IIS/10.0\r\n%s", date_line);
        return write_http_response(out, cap, "404 Not Found", headers, (const uint8_t *)iis10_404_body, sizeof iis10_404_body - 1, is_head, close_after);
    }

    snprintf(headers, sizeof headers, "Allow: GET, HEAD, OPTIONS, TRACE\r\nContent-Type: text/html\r\nServer: Microsoft-IIS/10.0\r\n%s", date_line);

    return write_http_response(out, cap, "405 Method Not Allowed", headers, (const uint8_t *)iis10_405_body, sizeof iis10_405_body - 1, false, close_after);
}
