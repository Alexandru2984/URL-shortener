#ifndef UTILS_H
#define UTILS_H

#include <stddef.h>

int generate_random_slug(char *slug_out, size_t len);
// Readable slug such as "quiet-otter-482". Easier to say, easier to guess.
int generate_word_slug(char *slug_out, size_t slug_len);
int generate_api_token(char *token_out, size_t token_out_len,
                       char *prefix_out, size_t prefix_out_len);
int hash_api_token(const char *token, char *hash_out, size_t hash_out_len);

void slugify(const char *input, char *output, int max_len);
int is_valid_http_url(const char *url, size_t max_len);
int is_safe_redirect_url(const char *url, const char *base_url, size_t max_len);
int is_valid_slug(const char *slug, size_t max_len);
// Valid UTF-8 without control characters.
int is_valid_text(const char *text);
int is_valid_tag_list(const char *tags, size_t max_len);
int is_valid_idempotency_key(const char *key, size_t max_len);
int append_utm_params(const char *url, const char *utm_source,
                      const char *utm_medium, const char *utm_campaign,
                      char *url_out, size_t url_out_len);
int merge_query_string_into_url(const char *base_url, const char *query_string,
                                char *url_out, size_t url_out_len);
int extract_url_hostname(const char *url, char *host_out, size_t host_out_len);
int match_domain_pattern(const char *domain, const char *pattern);
int is_social_crawler(const char *user_agent);
int is_hour_in_time_window(int current_hour, int start_hour, int end_hour);

void classify_user_agent(const char *user_agent, char *device_out, size_t device_out_len);
void classify_referrer(const char *referer, const char *base_url,
                       char *domain_out, size_t domain_out_len);
void sanitize_country_code(const char *raw_code, char *country_out, size_t country_out_len);
void sanitize_csv_field(const char *input, char *output, size_t output_len);
void html_escape(const char *input, char *output, size_t output_len);

void log_message(const char *format, ...);
void log_error(const char *format, ...);

// Password hashing (PBKDF2-HMAC-SHA-256). hash_out must be at least 128 bytes.
int hash_password(const char *password, char *hash_out, size_t hash_out_len);
int verify_password(const char *password, const char *stored_hash);
int is_password_hash(const char *stored_hash);
int password_needs_rehash(const char *stored_hash);

#endif
