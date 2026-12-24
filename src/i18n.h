#ifndef I18N_H
#define I18N_H

enum lang { LANG_EN, LANG_RO };

// Returns the translation, or the same pointer when there is none.
const char *tr(enum lang lang, const char *text);
const char *lang_code(enum lang lang);
enum lang lang_from_header(const char *accept_language);

#endif
