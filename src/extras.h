#ifndef EXTRAS_H
#define EXTRAS_H

// Self-contained features stored next to the links: private management tokens,
// encrypted one-time notes and abuse reports.

int extras_init(void);

// Management. Tokens are stored as SHA-256 hashes; 1 means the token matches.
int link_manage_check(const char *slug, const char *token);
char *link_manage_json(const char *slug);

// Notes hold ciphertext only: the key never leaves the browsers of sender and reader.
int note_create(const char *id, const char *ciphertext, int ttl_hours);
// Atomically returns and deletes a note. NULL when it is missing, expired or already read.
char *note_take(const char *id);
int cleanup_notes(void);

// Open reports about a link that was created anonymously; 0 for every other link.
int public_link_reports(const char *slug);
// Returns 0 = stored, 1 = already reported by this client, -1 = error.
int report_create(const char *slug, const char *reason, const char *details, const char *ip);
// Files a report for every active link whose destination is on the phishing list.
// Returns how many were new.
int report_threat_links(void);
int open_reports_count(void);
char *reports_list_json(void);
int report_resolve(int id, int disable_link);

#endif
