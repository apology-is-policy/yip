#ifndef YIP_IMTUI_BRIDGE_H
#define YIP_IMTUI_BRIDGE_H
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

int board_team_visible(void);
// What the row of jobs says of the helper while its room is off screen.
void board_team_parked(int state);
int board_jobs_fit(void);
const char *board_team_command(void);
const char *board_team_value(int index);
void board_team_assistant(const char *line, const char *name);
void board_team_sent(int waiting);
void board_team_reset(const char *title,const char *detail,const char *error,const char *copy,int unlocked);
void board_team_field(const char *label,const char *value,int secret);
void board_team_button(const char *id,const char *label);
void board_init(const char *unicode_sample, uint32_t foreground[256], uint32_t background[256]);
/* Roadmaps as data: begin, then each arc followed by its stations, then end. */
void board_arcs_begin(const char *drawn_rows, const char *drawn_inks);
void board_arc(const char *agent, const char *arc, const char *description, const char *note, int done, long long at);
void board_station(const char *id, const char *name, const char *description, const char *status, int detour);
void board_arcs_end(const char *recent);
void board_lamps(const char *pbx, const char *trunk, const char *trunk_text);
/* Rooms, in the order of the tabs: Board, Exchange, Roadmaps, Team, Frame room, Pair. */
void board_room(int index);
int board_room_current(void);
/* A room by the word it is asked for with, as in "--room pair": the first
   word of its name in small letters. -1 for a word that is no room's.
   board_room_words lists them. Neither needs board_init. */
int board_room_named(const char *word);
const char *board_room_words(void);
/* Says a sentence on the line under the room, for a few seconds. An empty
   one takes back what was said. */
void board_announce(const char *text);
int board_room_key(int code, unsigned int rune);
int board_take_quit(void);
const char *board_take_clipboard(void);
void board_close(void);
void board_action(const char *group, const char *label);
void board_field(const char *label, int kind);
/* The Frame room: its shelves in order, then a card for each action. Flags: 1 it only reads, 2 it is a job. */
void board_shelf(const char *name);
void board_frame_card(int index, int shelf, const char *about, const char *usual, const char *shown, int flags);
/* Implemented in Go: the text to copy, a record separator, then each word with its kind in front. */
char *board_command_line(int index, char **values, int count);
/* Implemented in Go: what the form will do with these values, a line a change; a line that begins with a unit separator is a closing remark. Empty for a form without such a list. */
char *board_effects(int index, char **values, int count);
int board_take_action(void);
/* Field order of the Add Extension form in actions.go. */
enum { EXT_LINE, EXT_ASSISTANT, EXT_NAME, EXT_WORKSPACE, EXT_FOLDER, EXT_PROFILE, EXT_WAKEUP, EXT_SHARED_SETTINGS, EXT_SEAT, EXT_INSTRUCTIONS, EXT_SHOW_LOCAL };
enum { EXT_REVIEW = 1, EXT_APPLY, EXT_DOCTOR, EXT_INSPECT, TRUNK_ARCHIVE, TRUNK_RESUME, TRUNK_CANCEL, EXT_LAUNCH, EXT_NEXT };
enum { NAME_NONE, NAME_PBX, NAME_PROJECT_LINE, NAME_PROJECT_EXTENSION };
char *board_name_warning(char *name, int kind);
int board_extension_task(void);
void board_extension_shortcut(int key);
int board_take_cancel(void);
void board_clear_secrets(int index);
const char *board_value(int index);
void board_result(const char *text, int state);
void board_lines(const char *lines, const char *relays, const char *client,const char *labels, const char *extensions, const char *pbx_lines, const char *launchable);
void board_extra(int index, const char *text, const char *inks);
int board_views(void);
void board_toggle_view(int index);
void board_key(int code, unsigned int rune);
int board_editing(void);
void board_leave_field(void);
void board_help(void);
// F12: the newest of the jobs that wait under the room.
void board_jobs(void);
int board_dismiss(void);
void board_snapshot(const char *line, const char *error, const char *transcript_id,
                    const char *transcript, const char *overview, const char *topology, const char *text_inks, const char *overview_inks, const char *topology_inks);
void board_add_call(const char *id, const char *subject, const char *status, const char *floor, const char *participants, const char *route, const char *progress, long long last, int turns);
/* The Exchange room: begin, then each Extension of the Line and each Line on this workstation, then end.
   Between them also: the server the Line reaches other workstations through, each Bay followed by those
   who wait for it, and the files Yip keeps in one Extension's folder. */
void board_exchange_begin(void);
void board_jack(const char *name, const char *actor, const char *workstation, const char *assistant, const char *wake, const char *folder,
                const char *profile, const char *branch, const char *busy, const char *state, long long contact, int launch);
void board_line_card(const char *name, const char *kind, int extensions, int paused);
void board_office(const char *address, long long entry);
void board_bay(const char *name, const char *state, const char *holder, const char *reason, long long expires);
void board_bay_claim(const char *owner, const char *state);
void board_kept(const char *extension);
void board_kept_file(const char *name, const char *what, const char *git);
void board_exchange_end(void);
/* The Pair room: the pair of the Line on the board, then each of its assistants followed by the limits of its plan
   and the last things it did, then end. Without a reading the snapshot only says that the Line is a pair's.
   A snapshot of a Line that is no pair's says none. */
void board_pair_begin(const char *name, const char *repository, int session, int read);
void board_pair_seat(const char *extension, const char *assistant, const char *pane, const char *model, const char *tokens_text,
                     const char *window_text, long long tokens, long long window, const char *tree, const char *branch, int ahead,
                     int changed, int missing, int running, const char *state, long long since, long long last, const char *problem);
void board_pair_limit(const char *name, int used, long long resets);
void board_pair_event(long long at, const char *kind, const char *name, const char *text, int failed);
void board_pair_end(void);
void board_pair_none(void);
/* The board runs in a tmux pane, so the Pair room offers the way to an
   assistant's pane. board_take_pane gives the tmux pane that was asked for,
   once; empty for none. */
void board_in_tmux(int yes);
const char *board_take_pane(void);
/* The Extension whose folder the open card wants read; empty for none. */
const char *board_kept_wanted(void);
int board_selected(void);
void board_select(int index);
int board_frame(int width, int height, float seconds, int mouse_x, int mouse_y,
                int mouse_down, float wheel, int toggle_calls, int toggle_chat,
                const uint32_t **colors, const uint32_t **glyphs);

#ifdef __cplusplus
}
#endif
#endif
