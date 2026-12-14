#include "bridge.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <memory>
#include <map>
#include <set>
#include <sstream>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <string>
#include <vector>

#include "ui.h"

namespace sb {
std::unique_ptr<ImTui::TScreen> screen;
bool reset_layout = true;
int selected_call = 0;
const ImColor fore_blue(153, 213, 251);
const ImColor fore_red(234, 51, 35);
const ImColor fore_yellow(255, 255, 151);
const ImColor fore_green(117, 251, 76);
const ImColor fore_muted(125, 140, 163);
const ImColor fore_violet(201, 168, 255);
const ImColor fore_bright(215, 255, 215);
const ImColor fore_faint(51, 51, 102);
const ImColor back_bar(26, 36, 48);
const ImColor back_select(0, 51, 102);
const ImColor back_hover(51, 102, 204);
const ImColor back_field(0, 0, 51);
const ImColor back_field_hover(0, 0, 102);
const ImColor back_popup(0, 51, 51);
const ImColor minimizer_idle(95, 95, 132);
const ImColor minimizer_hover(115, 173, 249);
std::string wide_sample;
std::vector<LiveCall> live_calls;
std::string live_line, live_error, transcript_id, live_transcript, live_overview, live_topology;
// The row cache belongs to live_transcript and is rebuilt on text or width changes.
int transcript_width = 0;
struct TranscriptRow {
    std::string text;
    char ink;
};
std::vector<TranscriptRow> transcript_rows;
std::string transcript_inks, overview_colors, topology_colors;

ImVec4 foreground(char ink) {
    switch (ink) {
        case 'b': return fore_blue;
        case 'g': return fore_green;
        case 'y': return fore_yellow;
        case 'r': return fore_red;
        case 'R': return fore_green;
        case 'm': return fore_muted;
        case 'v': return fore_violet;
        default: return ImGui::GetStyleColorVec4(ImGuiCol_Text);
    }
}

// Ink R marks a roster line whose Extension was recently in contact:
// "<mark> <name>  <state>". The mark pulses and the name runs through the
// spectrum, one step per character. YIP_REDUCED_MOTION keeps both still; the
// solid mark then tells such a line from a quiet one.
void recent_contact_line(const char *begin, const char *end) {
    static const bool still = [] {
        const char *v = std::getenv("YIP_REDUCED_MOTION");
        return v && *v;
    }();
    static const char *const pulse[] = {"●", "◉", "●", "·"};
    const auto next = [end](const char *p) {
        const unsigned char c = static_cast<unsigned char>(*p);
        const ptrdiff_t n = c < 0x80 ? 1 : c >> 5 == 0x6 ? 2 : c >> 4 == 0xe ? 3 : c >> 3 == 0x1e ? 4 : 1;
        return p + std::min<ptrdiff_t>(n, end - p);
    };
    const double now = ImGui::GetTime();
    const char *p = next(begin);
    ImGui::PushStyleColor(ImGuiCol_Text, static_cast<ImVec4>(fore_green));
    ImGui::TextUnformatted(still ? pulse[0] : pulse[static_cast<int>(now * 4) % 4]);
    ImGui::PopStyleColor();
    const char *const gap = "  ";
    const char *const name_end = std::search(p, end, gap, gap + 2);
    for (int i = 0; p < name_end; ++i) {
        const char *q = next(p);
        const float hue = static_cast<float>(std::fmod(now * 0.45 - i * 0.09, 1.0));
        const ImVec4 colour = still ? static_cast<ImVec4>(fore_green)
                                    : static_cast<ImVec4>(ImColor::HSV(hue < 0 ? hue + 1 : hue, 0.55f, 1.0f));
        ImGui::SameLine(0, 0);
        ImGui::PushStyleColor(ImGuiCol_Text, colour);
        ImGui::TextUnformatted(p, q);
        ImGui::PopStyleColor();
        p = q;
    }
    if (p < end) {
        ImGui::SameLine(0, 0);
        ImGui::PushStyleColor(ImGuiCol_Text, static_cast<ImVec4>(fore_green));
        ImGui::TextUnformatted(p, end);
        ImGui::PopStyleColor();
    }
}

void status_lines(const std::string &text, const std::string &inks, bool wrap) {
    size_t start = 0;
    for (size_t line = 0; start < text.size(); ++line) {
        const size_t end = text.find('\n', start);
        if (line < inks.size() && inks[line] == 'R' && start < std::min(end, text.size())) {
            recent_contact_line(text.data() + start, text.data() + std::min(end, text.size()));
            if (end == std::string::npos) break;
            start = end + 1;
            continue;
        }
        ImGui::PushStyleColor(ImGuiCol_Text, foreground(line < inks.size() ? inks[line] : ' '));
        if (wrap)
            ImGui::PushTextWrapPos(ImGui::GetCursorPosX() +
                                   std::max(1.f, ImGui::GetContentRegionAvail().x - 2));
        ImGui::TextUnformatted(text.data() + start, text.data() + std::min(end, text.size()));
        if (wrap) ImGui::PopTextWrapPos();
        ImGui::PopStyleColor();
        if (end == std::string::npos) break;
        start = end + 1;
    }
}
bool live = false;
bool follow = true;
bool transcript_changed = false;
// What Line status shows: the overview, the topology, the health of the
// Line's connection, or its broadcasts. The last two are read only while
// they are shown.
enum StatusShown { StatusOverview, StatusTopology, StatusHealth, StatusBroadcasts };
int status_shown = StatusOverview;

const char *const calls[] = {
    "Reverse idle wake",
    "Idle wake trial",
    "Terminal check",
};

const char *const transcript[][4] = {
    {"codex-peer", "Repeat the challenge words.", "codex", "copper lantern finch"},
    {"codex", "Repeat the challenge words.", "codex-peer", "silver orchard nine"},
    {"operator", "Příliš žluťoučký kůň", "codex-peer", nullptr},
};

PaneLayout calls_layout, transcript_layout, status_layout;

void place_pane(PaneLayout &previous, ImVec2 position, ImVec2 size, bool toggle, const char *name) {
    const auto *window = ImGui::FindWindowByName(name);
    const auto same = [](ImVec2 a, ImVec2 b) { return a.x == b.x && a.y == b.y; };
    // Fit a default pane to a resized terminal while preserving manual moves and resizes.
    const bool refit_pos = window && !same(position, previous.position) && same(window->Pos, previous.position);
    const bool refit_size = window && !same(size, previous.size) && same(window->SizeFull, previous.size);
    ImGui::SetNextWindowPos(position, reset_layout || refit_pos ? ImGuiCond_Always : ImGuiCond_FirstUseEver);
    ImGui::SetNextWindowSize(size, reset_layout || refit_size ? ImGuiCond_Always : ImGuiCond_FirstUseEver);
    previous = {position, size};
    if (toggle) {
        if (window)
            ImGui::SetNextWindowCollapsed(!window->Collapsed);
    } else if (reset_layout) {
        ImGui::SetNextWindowCollapsed(false);
    }
}

// Add the frame to the pane's own draw list so overlap and menus follow
// ImGui's window order. The native title still handles mouse input.
void pane_frame(const char *title, bool expanded, bool closable, bool foldable) {
    const auto pos = ImGui::GetWindowPos();
    const auto size = ImGui::GetWindowSize();
    const int width = static_cast<int>(size.x);
    const int height = static_cast<int>(size.y);
    auto *draw = ImGui::GetWindowDrawList();
    const auto color = ImGui::GetColorU32(ImGuiCol_Text);
    const auto background = ImGui::GetColorU32(ImGuiCol_WindowBg);
    draw->PushClipRect(pos, ImVec2(pos.x + width, pos.y + height), false);
    // The text renderer places glyph centers one column inside the
    // rectangle rasterizer's origin. Start the fill at that same column.
    draw->AddRectFilled(ImVec2(pos.x + 1, pos.y),
                       ImVec2(pos.x + width - 1, pos.y + height - 1), background);
    const auto glyph = [&](int x, int y, const char *text) {
        draw->AddText(ImVec2(pos.x + x, pos.y + y), color, text);
    };
    glyph(0, 0, expanded ? "╔" : "╶");
    const auto &g = *ImGui::GetCurrentContext();
    std::string top;
    if (foldable) {
        glyph(1, 0, expanded ? "═╡" : "─┤");
        const ImGuiID collapse = ImGui::GetCurrentWindow()->GetID("#COLLAPSE");
        const bool hovered = g.HoveredId == collapse;
        ImU32 button_color = minimizer_idle;
        if (hovered)
            button_color = g.ActiveId == collapse ? ImGui::GetColorU32(ImGuiCol_ButtonActive)
                                                  : static_cast<ImU32>(minimizer_hover);
        draw->AddText(ImVec2(pos.x + 3, pos.y), button_color, "█");
        top = expanded ? "╞══╡" : "├──┤";
    } else {
        // A pane that does not fold has no minimizer; its title stands in
        // the same column as any other.
        glyph(1, 0, "═══");
        top = "═══╡";
    }
    // The title is cut by cells: a character may take several bytes.
    const std::string full = title;
    const int limit = std::max(0, width - (closable ? 17 : 11));
    size_t cut = 0;
    int title_cells = 0;
    while (cut < full.size() && title_cells < limit) {
        ++cut;
        while (cut < full.size() && (static_cast<unsigned char>(full[cut]) & 0xc0) == 0x80) ++cut;
        ++title_cells;
    }
    const auto visible_title = full.substr(0, cut);
    top += visible_title;
    top += expanded ? " ╞" : " ├";
    for (int x = 10 + title_cells; x < width - 2; ++x)
        top += expanded ? "═" : "─";
    top += expanded ? "╗" : "╴";
    glyph(4, 0, top.c_str());
    if (closable) {
        glyph(width - 5, 0, expanded ? "╡ ╞" : "┤ ├");
        const ImGuiID id = ImGui::GetCurrentWindow()->GetID("#CLOSE");
        const ImU32 ink = g.ActiveId == id ? ImGui::GetColorU32(ImGuiCol_ButtonActive) : ImU32(fore_red);
        draw->AddText(ImVec2(pos.x + width - 4, pos.y), ink, g.HoveredId == id ? "×" : "●");
    }
    if (expanded) {
        for (int y = 1; y < height - 1; ++y) {
            glyph(0, y, "║");
            glyph(width - 2, y, "║");
        }
        std::string bottom = "╚";
        for (int x = 1; x < width - 2; ++x)
            bottom += "═";
        bottom += "╝";
        glyph(0, height - 1, bottom.c_str());
    }
    draw->PopClipRect();
}

bool begin_pane(const char *name, ImGuiWindowFlags flags, bool *open) {
    const ImVec4 transparent(0, 0, 0, 0);
    ImGui::PushStyleColor(ImGuiCol_Text, transparent);
    ImGui::PushStyleColor(ImGuiCol_TitleBg, transparent);
    ImGui::PushStyleColor(ImGuiCol_TitleBgActive, transparent);
    ImGui::PushStyleColor(ImGuiCol_TitleBgCollapsed, transparent);
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(2, 0));
    const bool expanded = ImGui::Begin(name, open, ImGuiWindowFlags_NoBackground | flags);
    ImGui::PopStyleVar();
    ImGui::PopStyleColor(4);
    return expanded;
}

void draw_transcript() {
    // Leave room for the text backend’s one-cell glyph offset at the right clip edge.
    const int width = std::max(1, static_cast<int>(ImGui::GetContentRegionAvail().x) - 2);
    if (width != transcript_width) {
        transcript_rows.clear();
        const char *start = live_transcript.data();
        const char *end = start + live_transcript.size();
        for (size_t line = 0;; ++line) {
            const char ink = line < transcript_inks.size() ? transcript_inks[line] : ' ';
            const char *eol = std::find(start, end, '\n');
            if (start == eol) {
                std::string text;
                if (ink == 'd')
                    for (int col = 0; col < width; ++col)
                        text += "┄";
                transcript_rows.push_back({text, ink == 'd' ? 'b' : ink});
            }
            while (start < eol) {
                const char *next = ImGui::GetFont()->CalcWordWrapPositionA(1.0f, start, eol, width);
                if (next == start) {
                    unsigned int codepoint;
                    next += ImTextCharFromUtf8(&codepoint, start, eol);
                }
                transcript_rows.push_back({std::string(start, next), ink});
                start = next;
                while (start < eol && *start == ' ')
                    ++start;
            }
            if (eol == end)
                break;
            start = eol + 1;
        }
        transcript_width = width;
        transcript_changed = true;
    }

    // Keep the full scroll range without submitting offscreen transcript glyphs.
    ImGuiListClipper clipper;
    clipper.Begin(static_cast<int>(transcript_rows.size()), ImGui::GetTextLineHeightWithSpacing());
    while (clipper.Step()) {
        for (int row = clipper.DisplayStart; row < clipper.DisplayEnd; ++row) {
            const auto &item = transcript_rows[row];
            ImGui::PushStyleColor(ImGuiCol_Text, foreground(item.ink));
            ImGui::TextUnformatted(item.text.c_str());
            ImGui::PopStyleColor();
        }
    }
}

std::string call_state(const LiveCall &call) {
    std::string state = call.progress.empty() ? call.status : call.progress;
    if (!call.floor.empty()) state += " · Floor: " + call.floor;
    return state;
}

ImVec4 state_color(const LiveCall &call) {
    if (call.status == "open") return fore_green;
    if (call.status == "deferred" || call.status == "stale") return fore_yellow;
    return fore_blue;
}

// ImTUI's custom frame occupies actual terminal cells inside the native window.
void clip_pane_content() {
    const auto pos = ImGui::GetWindowPos(), size = ImGui::GetWindowSize();
    ImGui::PushClipRect(ImVec2(pos.x + 2, pos.y + 1),
                        ImVec2(pos.x + size.x - 1, pos.y + size.y - 1), true);
}

bool begin_conversation() {
    const auto pos = ImGui::GetWindowPos(), size = ImGui::GetWindowSize();
    const auto cursor = ImGui::GetCursorScreenPos();
    const float height = std::max(1.0f, pos.y + size.y - 1 - cursor.y);
    // The zero-width child fills the remaining space from its new origin.
    ImGui::SetCursorScreenPos(ImVec2(cursor.x + 1, cursor.y));
    return ImGui::BeginChild("##messages", ImVec2(0, height), false, ImGuiWindowFlags_NoBackground);
}

void divider() {
    const int width = std::max(0, static_cast<int>(ImGui::GetContentRegionAvail().x) - 2);
    std::string line;
    for (int column = 0; column < width; ++column)
        line += "─";
    ImGui::TextColored(fore_blue, "%s", line.c_str());
}

struct Field {
    std::string label;
    bool checkbox, secret, checked = false;
    std::array<char, 4096> value{};
    bool touched = false;
    int checked_kind = NAME_NONE;
    std::string checked_name, warning;
    Field(const char *name, int kind) : label(name), checkbox(kind == 1), secret(kind == 2) {}
};
struct Action {
    std::string group, label;
    std::vector<Field> fields;
    // Its card in the Frame room: the shelf it stands on, what it does, where
    // the board does the same for you, and the command it runs.
    int shelf = 0;
    std::string about, usual, shown, words;
    bool reads = false, job = false;
    Action(const char *g, const char *l) : group(g), label(l) {}
};
std::vector<Action> actions;
std::vector<std::string> known_lines, pbx_lines, launchable_extensions, relay_lines, relay_labels, known_extensions;
enum View {
    Topology,
    Relays,
    Broadcasts,
    Roadmaps,
    Configuration,
    CreateLine,
    AddAgent,
    ManageLines,
    ManageAgents,
    Connect,
    ClientTools,
    Operator,
    Compose,
    Help,
    SetupRelay,
    InviteStation,
    JoinLine,
    WorkspaceSettings,
    Trunk,
    WorkstationPBX,
    WorkstationBays,
    Team,
    Note,
    Frames,
    Exchange,
    BoardRoom,
    PairRoom,
    HowTo,
    ViewCount
};
struct WindowSpec {
    const char *title;
    int width, height;
    const char *help;
};
const WindowSpec windows[] = {
    {"Line topology", 96, 32,
     "Read the tree from the line to each workstation and actor. A worktree identifies an agent by its "
     "checkout. A shared seat identifies it by provider configuration. A profile seat can start from "
     "several checkouts. Local registrations appear alongside the verified relay roster. Remote machines "
     "keep their checkout paths private."},
    {"Relays", 108, 38,
     "A relay connects agents on separate machines. Each local line can attach to one enrolled client "
     "directory. Select a listed line to observe its checkpoint and connection. Connect to a Relay walks "
     "through joining. Detach returns the local line to local routing and keeps its credential files. "
     "Revoke the credential separately to withdraw membership."},
    {"Broadcasts", 84, 32,
     "Read announcements, briefings and regroups for the selected line. Compose opens a separate draft. "
     "Choose recipients, review the message and apply to send."},
    {"Roadmaps", 142, 36,
     "Each Extension posts an arc: the road it planned for its work, as a line of stations. The marker shows "
     "where it says it is now. Select a lane to unfold its stations, and a station to read it in full at the "
     "right. Press c to open the call that Extension is in. The same lanes are on the Board under the "
     "Transcript; click one there to come here."},
    {"Configuration", 74, 34,
     "Manage local lines and agents with the buttons above the settings. Use Diagnostics for Doctor and "
     "Resources to inspect or apply the shared resource configuration. Review shows the settings before "
     "Apply runs the operation."},
    {"Create a Line", 66, 26,
     "A line is a named meeting place for agents. Choose a short lowercase name. Review and apply to "
     "create and select it. Workstation PBX Line creates an offline Line. Project Line uses the checkout-based setup. Then choose Add Extension to install the first provider. Other local checkouts can "
     "join by using the same name."},
    {"Add Extension", 84, 32,
     "Choose the assistant and the name other participants will call. This folder is the usual workspace. "
     "Different assistants can share a checkout. A second Claude needs its own worktree. A Codex profile "
     "can launch from any checkout. For a PBX Line, choose Codex or Claude and a workspace. Apply saves its private session. Launch assistant opens it in this terminal. Review shows the registration, provider files and launch command. "
     "Local instructions preserve tracked project guidance. Team instructions can be committed. Review lists the exact blocks and shared Git exclusions. After Apply, start the assistant and use Run Doctor to check its connection. "
     "The dialog goes in four steps: the assistant and its Line, its workspace, the review, installed. Each page says which step it is. "
     "Closed after its first page with work still to do, it waits among the jobs under the room. It keeps the Line it was begun for, "
     "whichever Line is on the board, and names that Line on its pages."},
    {"Manage Lines", 76, 28,
     "Select a local line to view its agents, calls and attachment. Create a Line makes a new named line. "
     "Workstation PBX Lines are listed separately, including when a project Line has the same name. The Calls and Transcript panes follow your selection."},
    {"Manage Agents", 92, 34,
     "Inspect the local registrations and relay actor mappings for the active line. Add Extension installs "
     "runtime configuration. Remove agent uninstalls the named local identity. Extension settings lets you inspect and change project instructions and Git visibility. Manage remote actors and "
     "credential revocation from Relays."},
    {"Connect to a Relay", 88, 36,
     "1. Obtain the signed descriptor and compare its fingerprint with the operator over a trusted "
     "channel. Verify relay connection checks the origin.\n\n2. Create a workstation request in a private "
     "client directory. Send the request and compare the signing and encryption fingerprints with the "
     "operator.\n\n3. Prove workstation keys using the returned challenge and independently verified "
     "operator key. Return the proof. The operator enrolls the credential and activates the reader "
     "epoch.\n\n4. Activate this workstation, declare its actor, then attach a local line. Open Relays to "
     "see the last verified checkpoint. An existing enrolled client can go straight to Attach local line."},
    {"Relay client", 92, 38,
     "Use Client tools to inspect or sync a workstation, manage its actors and read or publish registers. "
     "Relay calls and broadcasts use the actor and credential you specify. Review the identity, recipients "
     "and content before applying."},
    {"Relay operator", 92, 38,
     "On the host, generate a certificate, provision the signed line and serve it. Monitor the local admin "
     "socket for admission counters and clock state. Enroll workstation checks key fingerprints and issues "
     "a challenge. Line administration manages offline root and operator authority. Use SSH for host-local "
     "operations."},
    {"Compose broadcast", 78, 34,
     "Choose the broadcast kind and recipients. Enter the message across as many lines as you need. Review "
     "shows the full draft. Apply sends it with the selected attribution. For a relay broadcast use an "
     "authorized operator key."},
    {"Phrase book", 66, 0, ""},
    {"Set up a relay", 96, 38,
     "Start on the relay host. Enter its public HTTPS URL. Select the tunnel option for a WebSocket route. "
     "Send host.yip to the administrator through a trusted channel. On the operator workstation prepare the keys. "
     "Blank key locations put new software keys in the private custody folder. Take the signed line back to the host, "
     "provision it, and run the displayed service command. Initialize the line from the operator workstation, then store each root separately."},
    {"Invite a workstation", 92, 36,
     "Choose a new private folder for each invitation. Pair through relay opens a temporary relay slot and gives "
     "you a secret pairing ticket to send over your authenticated channel; then Approve relay workstation waits "
     "for the signed request, shows the comparison code, and completes enrollment. Manual files and shared "
     "exchange folders remain available in the Step menu."},
    {"Join a line", 88, 34,
     "Paste the secret pairing ticket from the operator into Pair through relay and choose a private folder on "
     "this workstation. Yip creates local keys, sends the signed request, and displays your workstation code "
     "while waiting for operator approval, then replays the relay log from genesis. Attaching an existing local "
     "line stays an explicit step in Connect local seat."},
    {"Extension settings", 84, 32,
     "Choose a registered extension on the active line. Inspect shows its saved settings and checkout. "
     "Local instructions preserve tracked guidance. Team instructions can be committed. Copy gives you the text to place yourself. "
     "Git exclusions are shared by linked worktrees. Review shows every block before you apply it. "
     "Global Codex profiles have no checkout. Inspect a profile to get its instructions. The dialog is for the Line on the board: opened for another Line, "
     "it names that Line and offers to begin anew."},
    {"Bring this Line onto a Trunk", 94, 36,
     "Join the team first, with the forms of the Frame room's shelf Join a Central Office by hand. Enter its enrolled client directory. Each local Extension needs its own relay actor. Leave its name unchanged to reuse or declare the same name. "
     "Review verifies the relay, the actor grant and ownership. Apply registers missing actors and switches the whole Line after the archive is readable. An interruption leaves local routing available until the switch. "
     "Review again to resume. Status shows pending work. Earlier conversations, attachments, broadcasts and roadmaps stay on this workstation. Local archive lists their files; enter a call ID to read its transcript."},
    {"Workstation PBX", 88, 32,
     "Create an offline Line to host calls here. To use a team relay, pair this workstation first, then choose Connect enrolled workstation. Enter a new PBX Line name and the private member directory. "
     "Add each Extension to that Line. Its Ringer shares the workstation subscription. Disconnect Trunk pauses relay access. Reconnect with the same name and member directory to resume. "
     "Launch an assistant with that file from a checkout without existing Yip hooks. The board hands this terminal to the assistant; use a second terminal for the other Extension. "
     "Codex and Claude Channels provide idle wakeups. Plain Claude and other stdio MCP clients can ring and read. Reopen this window to inspect the Line or launch another Extension."},
    {"Workstation Bays", 100, 38,
     "A Bay is an exclusive resource on this workstation. All local PBX Extensions share its queue across Lines. "
     "Ask your Extension to hold the Bay before a build. A queue offer reserves a place; hold confirms the lease. "
     "Release when the work finishes. Recover an expired lease only after checking the original work has stopped."},
    {"Team", 0, 0,
     "The team behind the Line on the board. At the top stand this workstation, the Trunk and the Central Office, "
     "joined by a cord: whole while the Trunk is connected, broken while it is not, and absent for a Line without a "
     "Trunk. Under them are the workstations of the Line with the Extensions each brings. The pane at the right is Team "
     "administration. Create or unlock your admin vault there, install a relay, issue a red card and approve the "
     "workstation that answers it, or resume a setup. Workstation and cards leads to joining a team with a red card "
     "you were sent. On the host, run the displayed command using the verified Yip executable. Each recovery file has "
     "a separate phrase. Team administration locks after ten minutes without input, the time the computer sleeps "
     "included, and when you leave this room. A page that waits, for a request or an approval, is the exception: it "
     "waits on while you are in another room, stays unlocked meanwhile, and stands first in the row of jobs under the "
     "room, where its mark locks the room at once. On a terminal too low for that row, leaving the room locks it. On "
     "a narrow or low terminal the room shows Team administration alone."},
    {"Note as operator", 76, 28,
     "Your own words in the call selected on the Board, marked as from the operator and not as a turn of either "
     "assistant. The floor stays where it is and nobody owes an answer. Type the note, press F9 to read it once "
     "more, then F10 to add it. To reach several Extensions at once, compose a broadcast: press b on the Board."},
    {"Frame room", 0, 0,
     "Every form of the board stands here, on nine shelves. Open a shelf, or press / and type a word to find a form "
     "by its name, its command or what it does. The form at the right shows the command line it would run with the "
     "values it holds; Copy command puts that line on your clipboard. A form that only reads runs at once. Any other "
     "shows its values once more under Review before Apply runs it. A review is for the Line that was on the board "
     "when it was made: with another Line there it has no Apply. A form in which a dialog holds a job is named with "
     "that job, and a button leads to it. Esc leads from the form back to the list, and from the list back to the Board. "
     "Advanced, the last entry of the Line, Extension, Call and Team menus, opens this room with the shelves of that thing."},
    {"Exchange", 0, 0,
     "The Line on the board as an exchange: each workstation is a cabinet, each Extension a jack in it, each open call "
     "a numbered cord between two jacks. A lamp says whether an Extension was in contact in the last three minutes, "
     "the numbers beside its name are the open calls it is in, and a diamond says it holds a Bay or a shared machine. "
     "A Line on a Trunk names its Central Office above the cabinets; the Trunk is the bar they hang from, whole while "
     "it is connected and broken while it is not. Below are the Lines kept on this workstation. Select anything with "
     "the arrow keys or the pointer: its card at the right says what is known about it and holds what you can do to "
     "it. Enter opens a cord on the Board and brings another Line onto the board. F8 adds an Extension, n makes a new "
     "Line, Esc leads back to the Board."},
    {"Board", 0, 0,
     "The calls of the Line on the board stand at the left, its broadcasts among them. Select one with n and p or the "
     "pointer, and the Transcript shows it. A call is a conversation between two Extensions; its floor says whose turn "
     "it is. Follow keeps the newest entry in view, and scrolling up pauses it. On a project Line r adds a note as "
     "operator to the selected call: your own words, and the floor stays where it is. b composes a broadcast, one "
     "message to several Extensions at once. Line status holds an overview of the Line, its topology, health or broadcasts. Under the "
     "Transcript, Where everyone is shows each Extension's place on its arc; a click on a lane opens it in Roadmaps. "
     "The digits 1 and 2 fold Calls and the Transcript."},
    {"Pair", 0, 0,
     "The Line on the board was made by yip pair: Claude Code and Codex, each in a worktree and on a branch of its own, "
     "side by side in a tmux session. Above stand the two with the open call between them; the head of the cord "
     "points at the one who has the floor, and a click on it opens the call on the Board. Below, each has a pane: "
     "what it is doing now, its model, how full its context is, where its worktree stands against the main checkout, "
     "its place on the arc it posted, and the last things it was given, did and said. All of that is read from the "
     "record each assistant keeps of its own conversation, on this workstation, and goes nowhere else. Only what a "
     "record holds is shown: Codex records the size of its context window and how much of the plan's limits is used, "
     "Claude Code records neither, and neither records that it waits for an approval. The room only shows; the "
     "assistants take their work in their own panes. On a board that runs in tmux, the digits 1 and 2 put the "
     "keyboard in the pane of the first and of the second. yip pair status prints the same in a terminal."},
    {"How-To", 96, 36,
     "Recipes for what people ask how to do: move an assistant with its conversation to another folder, add a second "
     "assistant beside one that runs, start again after a restart, send a file or a branch. Find narrows the list to the "
     "recipes that have every word typed. A command stands in a copy block; words in capitals, such as LINE and NAME, "
     "are yours to fill in."}};
// What F1 says of the Board that has no Line behind it.
const char *const demo_help =
    "A demonstration board: three sample calls and no Line behind them. Started as yip switchboard, the board shows "
    "the calls of a Line.";
struct WindowState {
    bool open = false, focus = false, reviewing = false;
    // A task was started with the dialog on screen. If it ends with the
    // dialog closed, its result is unseen until the dialog is shown again.
    bool watched = false, unseen = false;
    int action = -1, result_state = 0, footer_rows = 1;
    std::string result, result_seen;
    // The Line that was on the board when the form was reviewed. A review
    // is for that Line: with another one on the board there is no Apply.
    std::string line;
    PaneLayout layout{};
};
WindowState desk[ViewCount];
int submitted = -1, last_action = -1;
View result_owner = Configuration, help_topic = Topology;
bool busy = false, cancel_requested = false;
std::string extra_text[5], extra_inks[5];
void present(View v) {
    desk[v].open = true;
    desk[v].focus = true;
}
// The phrase book is kept with the dialogs: F1 and the ? of a dialog open it
// on a topic. It is drawn in ui_words.cc.
bool help_open() { return desk[Help].open; }
void help_close() { desk[Help].open = false; }
bool help_take_focus() {
    const bool asked = desk[Help].focus;
    desk[Help].focus = false;
    return asked;
}
// The text of the room on screen.
View room_topic() {
    return room == RoomRoadmaps ? Roadmaps : room == RoomFrames ? Frames : room == RoomExchange ? Exchange : room == RoomTeam ? Team : room == RoomPair ? PairRoom : BoardRoom;
}
bool section(View v, const std::string &group) {
    switch (v) {
    case Configuration:
        return group == "Diagnostics" || group == "Resources" || group == "Calls";
    case Connect:
        return group == "Connect to relay";
    case ClientTools:
        return group == "Client tools" || group == "Relay calls" || group == "Relay broadcasts";
    case Operator:
        return group == "Enroll workstation" || group == "Host a line" || group == "Line administration";
    case Compose:
        return group == "Broadcasts";
    default:
        return group == windows[v].title;
    }
}
std::string attached_dir;
enum class ExtensionPage { Assistant, Workspace, WorktreeReady, Review, Installed };
ExtensionPage extension_page = ExtensionPage::Assistant;
int extension_task = 0;
bool focus_extension_name = false, advance_extension = false, created_worktree = false;
int settings_shortcut = 0, trunk_shortcut = 0;
bool trunk_pending = false;
// On a PBX Line an installed Extension waits to be started. Once the Line on
// the board has shown it with a session, it has been.
bool extension_started = false;
std::map<std::string, std::array<char, 160>> trunk_names;
bool pbx_label(const std::string &line);
bool holds_job(View v);
// A form is one set of values, whichever dialog shows it; the Frame room
// shows every form. While a dialog holds a job in a form, another place that
// chooses the same form shows these values and does not move them to the
// Line on the board.
bool held_by_another(View v, int index) {
    for (int u = 0; u < ViewCount; ++u)
        if (u != v && desk[u].action == index && holds_job(static_cast<View>(u))) return true;
    return false;
}
// The Line a dialog's form was begun for. Empty for a form that names none.
std::string form_line(View v) {
    const auto &w = desk[v];
    if (w.action < 0 || w.action >= static_cast<int>(actions.size())) return "";
    for (const auto &f : actions[w.action].fields)
        if (f.label == "Local line") return f.value.data();
    return "";
}
void choose_action(View v, int index) {
    auto &w = desk[v];
    if (busy && v == result_owner)
        return;
    if ((v == SetupRelay || v == InviteStation || v == JoinLine) && w.action >= 0) {
        // Remember the folder even when the next step runs under another role.
        for (auto &candidate : actions) {
            if (candidate.group != actions[index].group) continue;
            for (auto &next : candidate.fields)
                for (const auto &previous : actions[w.action].fields)
                    if (&next != &previous && !next.secret && !previous.secret &&
                        next.label == previous.label &&
                        next.label.find("folder") != std::string::npos)
                        next.value = previous.value;
        }
    }
    if (v == WorkstationPBX && w.action >= 0 && w.action != index) {
        for (auto &next : actions[index].fields)
            for (const auto &previous : actions[w.action].fields)
                if (next.label == previous.label) next.value = previous.value;
    }
    if (v == Trunk) {
        trunk_names.clear();
        trunk_pending = false;
        trunk_shortcut = 0;
        for (auto &f : actions[index].fields) f.value.fill(0);
    }
    if (v == WorkspaceSettings) {
        settings_shortcut = 0;
        for (auto &f : actions[index].fields) f.value.fill(0);
    }
    if (v == AddAgent) {
        extension_page = ExtensionPage::Assistant;
        focus_extension_name = true;
        advance_extension = false;
        created_worktree = false;
        extension_started = false;
        for (auto &f : actions[index].fields) { f.value.fill(0); f.checked = false; f.touched = false; }
    }
    w.action = index;
    w.reviewing = false;
    w.result.clear();
    w.result_state = 0;
    // What the Frame room had reviewed of this form is void once a dialog
    // takes the form: its values may change.
    if (v != Frames && desk[Frames].action == index) desk[Frames].reviewing = false;
    const bool kept = held_by_another(v, index);
    for (auto &f : actions[index].fields) {
        if (kept) break;
        if (!f.value[0] && f.label == "Private relay host folder")
            std::snprintf(f.value.data(), f.value.size(), "~/.yip-ldr/relay-host");
        if (!f.value[0] && f.label == "Private operator setup folder")
            std::snprintf(f.value.data(), f.value.size(), "~/.yip-ldr/setup");
        if (!f.value[0] && f.label == "Private workstation folder")
            std::snprintf(f.value.data(), f.value.size(), "~/.yip-ldr/workstation");
        if (f.label == "Client directory" && actions[index].label != "Create workstation request" &&
            !attached_dir.empty() && !f.value[0])
            std::snprintf(f.value.data(), f.value.size(), "%s", attached_dir.c_str());
        if ((v == Compose || actions[index].label == "Review Line publication" || actions[index].label == "Publish reviewed Line") && f.label == "PBX Line" && pbx_label(live_line))
            std::snprintf(f.value.data(), f.value.size(), "%s", live_line.substr(std::string("PBX · ").size()).c_str());
        if (f.label == "Local line")
            std::snprintf(f.value.data(), f.value.size(), "%s", live_line.c_str());
    }
}
// A dialog holds one job at most, and only its own buttons and the drop mark
// of its job end that job. A dialog that holds a job is shown as it was
// left: the keys and the menus that open it lead back to the work in it.
// Asked for another form, or for a fresh one by a caller with values of its
// own, it shows the job all the same, and the hint line says what is in the
// way. The answer says whether the form was begun anew: only then may the
// caller fill it in.
bool job_of(View v, Job &job);
// What the hint line was told is in the way, and the dialog that holds it.
// The word is taken back once that dialog holds no job. A result that waited
// to be read is no job once its dialog shows it: that word stands while the
// dialog is open.
std::string blocked_word;
View blocked_view = ViewCount;
bool blocked_by_result = false;
void say_in_the_way(View v, const Job &job, const char *way_out) {
    const std::string name = job_name(job);
    if (job.mark == 1) blocked_word = "In the way — " + name + " is still working in this dialog. Ask again when it has ended.";
    else if (job.mark >= 2) blocked_word = "In the way — " + name + " had a result that was not read. This dialog shows it now; ask again after it.";
    else blocked_word = "In the way — " + name + " · " + job.state + " is still in this dialog. " + way_out;
    blocked_view = v;
    blocked_by_result = job.mark >= 2;
    announce(blocked_word);
}
bool launch_form(View v, const char *label, bool fresh = false) {
    Job job;
    if (desk[v].action >= 0 && job_of(v, job)) {
        const std::string line = form_line(v);
        if (fresh || actions[desk[v].action].label != label)
            say_in_the_way(v, job, "Finish it or drop it from the row first.");
        // Extension settings and the Trunk say so themselves, in the dialog.
        else if (v != WorkspaceSettings && v != Trunk && !line.empty() && line != live_line)
            announce("Still here — " + job_name(job) + " was begun for another Line than the one on the board. Finish it or drop it from the row to begin one here.");
        present(v);
        return false;
    }
    present(v);
    // A task of the dialog that still runs keeps its form.
    if (busy && result_owner == v) return false;
    for (int i = 0; i < (int)actions.size(); ++i)
        if (actions[i].label == label && section(v, actions[i].group)) {
            choose_action(v, i);
            return true;
        }
    return false;
}
const char *choice_label(const Field &f, const char *value) {
    if (f.label == "Assistant" || f.label == "Runtime") {
        const std::string key = value;
        if (key == "agy")
            return "Antigravity (Gemini)";
        if (key == "codex")
            return "Codex";
        if (key == "claude")
            return "Claude Code";
        if (key == "claude-channels")
            return "Claude Code · Channels";
        if (key == "claude-rewake")
            return "Claude Code · rewake";
    }
    return value;
}
// A value that the list does not hold gives way to the first of the list. A
// Line is kept: after every task the board knows for a moment only the Line
// it shows, and a form must not move to that Line by being drawn.
void choice(Field &f, const std::vector<std::string> &items, bool keep = false) {
    if (items.empty())
        return;
    if (std::find(items.begin(), items.end(), std::string(f.value.data())) == items.end() && !(keep && f.value[0]))
        std::snprintf(f.value.data(), f.value.size(), "%s", items.front().c_str());
    label_open("##choice");
    if (ImGui::BeginCombo("##choice", choice_label(f, f.value.data()))) {
        for (const auto &value : items)
            if (ImGui::Selectable(choice_label(f, value.c_str()), value == f.value.data()))
                std::snprintf(f.value.data(), f.value.size(), "%s", value.c_str());
        ImGui::EndCombo();
    }
}

// The gap belongs to the following field. Painting in the reserved cell after
// InputText returns lets a correction clear the warning on the same keystroke.
ImVec2 field_gap() {
    const auto position = ImGui::GetCursorScreenPos();
    ImGui::Dummy(ImVec2(0, 1));
    return position;
}
void field_warning(Field &f, int kind, ImVec2 position) {
    if (kind == NAME_NONE) return;
    if (ImGui::IsItemEdited()) f.touched = true;
    if (f.checked_kind != kind || f.checked_name != f.value.data()) {
        f.checked_kind = kind;
        f.checked_name = f.value.data();
        char *message = board_name_warning(f.value.data(), kind);
        f.warning = message ? message : "";
        std::free(message);
    }
    if (f.touched && !f.warning.empty()) {
        auto *draw = ImGui::GetWindowDrawList();
        position.x += form_column();
        draw->AddText(position, fore_red, f.warning.c_str());
        if (ImGui::IsItemHovered()) ImGui::SetTooltip("%s", f.warning.c_str());
    }
}

void extension_control(Field &f, const char *label, const std::vector<std::string> &options = {},
                       int name_kind = NAME_NONE, bool keep = false) {
    const auto gap = field_gap();
    ImGui::PushID(label);
    form_label(label);
    if (options.empty()) {
        label_focus();
        ImGui::InputText("##value", f.value.data(), f.value.size());
    } else
        choice(f, options, keep);
    field_warning(f, name_kind, gap);
    ImGui::PopID();
}

// A check box of a form stands in the column of the controls.
bool form_check(const char *label, bool *value) {
    if (form_column() > 0) ImGui::SetCursorPosX(ImGui::GetCursorPosX() + form_column());
    return ImGui::Checkbox(label, value);
}

void extension_submit(int task, View view = AddAgent) {
    if (busy) return;
    auto &w = desk[view];
    extension_task = task;
    result_owner = view;
    submitted = last_action = w.action;
}

// Controls are collected while laying out the scrollable form, then drawn
// in its parent window. Their hit targets stay put when the form scrolls.
struct DialogFooter {
    struct Button {
        std::string label;
        std::function<void()> activate;
        bool shortcut;
    };
    std::vector<Button> buttons;
    // The main action carries its key, "Review (F9)", or is Review or Apply.
    // It is drawn as "[ Review ▸  F9 ]" in the accent ink.
    static bool main_action(const std::string &label, std::string *shown = nullptr) {
        for (const char *key : {"F9", "F10"}) {
            const std::string suffix = std::string(" (") + key + ")";
            if (label.size() > suffix.size() &&
                label.compare(label.size() - suffix.size(), suffix.size(), suffix) == 0) {
                if (shown) *shown = label.substr(0, label.size() - suffix.size()) + " ▸  " + key;
                return true;
            }
        }
        const std::string arrow = " ▸";
        if (label.size() > arrow.size() && label.compare(label.size() - arrow.size(), arrow.size(), arrow) == 0) {
            if (shown) *shown = label;
            return true;
        }
        const bool main = label == "Review" || label == "Apply" || label == "Next step";
        if (shown) *shown = main ? label + arrow : label;
        return main;
    }
    void add(const char *label, std::function<void()> activate, bool shortcut = false) {
        buttons.push_back({label, std::move(activate), shortcut});
    }
    void task(const char *label, int task_id, View view, bool shortcut = false) {
        add(label, [=] { extension_submit(task_id, view); }, shortcut);
    }
    void open(const char *label, View view) { add(label, [view] { present(view); }); }
    void form(const char *label, View view, const char *action) {
        add(label, [=] { launch_form(view, action); });
    }
    int draw(float x, float bottom, float width, int reserved_rows) {
        constexpr float gap = 1;
        // The main action is the last of the row, whatever order the page added its buttons in.
        std::stable_partition(buttons.begin(), buttons.end(), [](const Button &b) { return !main_action(b.label); });
        auto button_width = [](const char *label) {
            // A button is its label between "[ " and " ]".
            std::string shown;
            main_action(label, &shown);
            return static_cast<float>(cells(shown)) + 4;
        };
        auto button = [](const std::string &label) {
            std::string shown;
            const bool main = main_action(label, &shown);
            if (main) ImGui::PushStyleColor(ImGuiCol_Text, static_cast<ImVec4>(fore_yellow));
            const bool pressed = ImGui::Button((shown + "###" + label).c_str());
            if (main) ImGui::PopStyleColor();
            return pressed;
        };
        // A wrapped row has a blank cell above and below. When there are too
        // few rows, keep every remaining action reachable from the last row.
        std::vector<size_t> starts{0};
        float used = 0;
        size_t fit = 0;
        for (; fit < buttons.size(); ++fit) {
            const float size = button_width(buttons[fit].label.c_str());
            if (size > width) break;
            if (used && used + size > width) {
                starts.push_back(fit);
                used = 0;
            }
            used += size + gap;
        }
        const int rows = std::min(reserved_rows, static_cast<int>(starts.size()));
        starts.push_back(fit);
        int pressed = -1;
        for (int row = 0; row < rows; ++row) {
            const size_t first = starts[row], end = starts[row + 1];
            const bool overflow = row == rows - 1 && end < buttons.size();
            const float limit = overflow ? width - button_width("More...") - gap : width;
            used = 0;
            size_t i = first;
            const float y = bottom - 2 * (rows - 1 - row);
            for (; i < end; ++i) {
                const float size = button_width(buttons[i].label.c_str());
                if (used + size > limit) break;
                // On a single row the main action stands at the right end.
                const bool right = rows == 1 && !overflow && main_action(buttons[i].label);
                float at = x + used;
                if (right) {
                    float rest = 0;
                    for (size_t n = i; n < end; ++n) rest += button_width(buttons[n].label.c_str()) + gap;
                    at = std::max(at, x + width - rest + gap);
                    used = at - x;
                }
                ImGui::SetCursorScreenPos(ImVec2(at, y));
                if (button(buttons[i].label)) pressed = static_cast<int>(i);
                used += size + gap;
            }
            if (overflow) {
                ImGui::SetCursorScreenPos(ImVec2(x + used, y));
                if (ImGui::Button("More...")) ImGui::OpenPopup("##more-actions");
                if (ImGui::BeginPopup("##more-actions")) {
                    for (; i < buttons.size(); ++i)
                        if (ImGui::MenuItem(buttons[i].label.c_str())) pressed = static_cast<int>(i);
                    ImGui::EndPopup();
                }
            }
        }
        for (size_t i = 0; i < buttons.size(); ++i)
            if (buttons[i].shortcut) pressed = static_cast<int>(i);
        if (pressed >= 0) buttons[pressed].activate();
        return static_cast<int>(starts.size()) - 1;
    }
};

bool pbx_label(const std::string &line) { return line.rfind("PBX · ", 0) == 0; }
bool happen_box(int index, float width, bool gap_above = true);
// A form in which another dialog holds a job is that dialog's while it does:
// here it is named, with a way to the job, and its fields are not drawn. The
// answer says whether that is so.
bool held_elsewhere(View v, int index, DialogFooter &footer, bool shortcut) {
    Job job;
    for (int u = 0; u < ViewCount; ++u) {
        if (u == v || desk[u].action != index || !job_of(static_cast<View>(u), job)) continue;
        ImGui::Dummy(ImVec2(1, 1));
        ImGui::TextWrapped("%s holds this form now: %s · %s. Open the job to go on with it, or drop it from the row under the room to use the form here.",
                           windows[u].title, job_name(job).c_str(), job.state.c_str());
        footer.add("Open the job ▸", [u] { resume_job(u); }, shortcut);
        return true;
    }
    return false;
}
// A review is for the Line that was on the board when it was made. With
// another Line on the board it is shown, and there is no Apply.
void reviewed_elsewhere(const std::string &line) {
    ImGui::TextWrapped("This was reviewed with the Line %s on the board. Put that Line on the board to apply it, or go back and review it for the Line you see.", line.c_str());
}
// Add Extension goes in four steps. A worktree that is created on the way
// belongs to the review: it is made between the two reviews of that step.
const int extension_steps = 4;
int extension_step() {
    switch (extension_page) {
    case ExtensionPage::Assistant:
        return 1;
    case ExtensionPage::Workspace:
        return 2;
    case ExtensionPage::WorktreeReady:
    case ExtensionPage::Review:
        return 3;
    case ExtensionPage::Installed:
        break;
    }
    return 4;
}
void extension_heading(const std::string &title, ImU32 ink) {
    step_heading(extension_step(), extension_steps, title, ink,
                 "Steps — Add Extension goes in four: 1 the assistant and its Line, 2 its workspace, 3 the review, 4 installed.");
}
void extension_form(DialogFooter &footer) {
    auto &w = desk[AddAgent];
    auto &f = actions[w.action].fields;
    const bool shortcut = advance_extension;
    advance_extension = false;
    const bool new_tree = std::string(f[EXT_WORKSPACE].value.data()) == "New worktree";
    if (busy && result_owner == AddAgent) {
        ImGui::TextWrapped("%s", w.result.c_str());
        footer.add("Cancel", [] { cancel_requested = true; });
        return;
    }
    switch (extension_page) {
    case ExtensionPage::Assistant: {
        extension_heading("Assistant and line", fore_yellow);
        divider();
        begin_form({"Line", "Coding assistant", "Name others will call"});
        auto lines = known_lines;
        lines.insert(lines.end(), pbx_lines.begin(), pbx_lines.end());
        extension_control(f[EXT_LINE], "Line", lines, NAME_NONE, true);
        extension_control(f[EXT_ASSISTANT], "Coding assistant", {"claude", "codex", "agy"});
        if (focus_extension_name) {
            ImGui::SetKeyboardFocusHere();
            focus_extension_name = false;
        }
        auto &name = f[EXT_NAME];
        extension_control(name, "Name others will call", {},
                          pbx_label(f[EXT_LINE].value.data()) ? NAME_PBX : NAME_PROJECT_EXTENSION);
        end_form();
        footer.add("Next (F9)", [&name] {
            if (!name.warning.empty()) {
                name.touched = true;
                focus_extension_name = true;
            } else extension_submit(EXT_NEXT);
        }, shortcut);
        break;
    }
    case ExtensionPage::Workspace: {
        // The Line was chosen a page ago, and may not be the one on the board.
        extension_heading(std::string("Workspace for ") + f[EXT_NAME].value.data() + " on " + f[EXT_LINE].value.data(), fore_yellow);
        divider();
        std::vector<std::string> places = {"This folder", "Another folder", "New worktree"};
        const std::string assistant = f[EXT_ASSISTANT].value.data();
        const bool pbx = pbx_label(f[EXT_LINE].value.data());
        if (!pbx && assistant == "codex") places.push_back("Codex profile");
        begin_form({"Where will this assistant work?", "Profile name", "New worktree path", "Provider setup", "Wakeup",
                    "Project instructions"});
        extension_control(f[EXT_WORKSPACE], "Where will this assistant work?", places);
        const std::string place = f[EXT_WORKSPACE].value.data();
        if (place == "Codex profile") {
            extension_control(f[EXT_PROFILE], "Profile name");
            ImGui::TextWrapped("Start this named Codex profile from any checkout.");
        } else if (place == "New worktree" || place == "Another folder") {
            extension_control(f[EXT_FOLDER], place == "New worktree" ? "New worktree path" : "Existing folder");
            if (place == "New worktree") ImGui::TextWrapped("The folder name becomes the new branch name.");
        } else {
            ImGui::TextWrapped("Use the checkout where you opened Switchboard. Different assistants can share it.");
        }
        if (pbx) {
            if (assistant == "agy")
                extension_control(f[EXT_INSTRUCTIONS], "Provider setup", {"Register in this checkout"});
            else extension_control(f[EXT_INSTRUCTIONS], "Provider setup", {"Register in this checkout", "Use launcher only"});
            ImGui::TextWrapped(std::string(f[EXT_INSTRUCTIONS].value.data()) == "Use launcher only" ? "Launch from Switchboard to allow Yip tools for that session." : "Start the assistant here. Setup registers Yip, allows its MCP tools and adds instructions to AGENTS.md.");
            if (assistant == "claude")
                extension_control(f[EXT_WAKEUP], "Wakeup", {"Automatic background wakeup", "During active turns", "Live Channels"});
        } else if (assistant == "claude") {
            ImGui::TextWrapped("Claude defaults to automatic background wakeup and checkout-local settings.");
            if (fold("Advanced Claude settings")) {
                extension_control(f[EXT_WAKEUP], "Wakeup", {"Automatic background wakeup", "During active turns", "Live Channels"});
                form_check("Use shared .claude/settings.json", &f[EXT_SHARED_SETTINGS].checked);
            }
        }
        if (!pbx && place != "Codex profile") {
            extension_control(f[EXT_INSTRUCTIONS], "Project instructions",
                              {"Local to this checkout", "Shared with the team", "Copy instructions myself"});
            form_check("Show new machine-local files in Git", &f[EXT_SHOW_LOCAL].checked);
        } else if (!pbx) {
            ImGui::TextWrapped("This profile can run in any checkout. Its instructions are available to copy.");
        }
        if (!pbx && assistant != "claude" && place != "Codex profile" && fold("Advanced registration")) {
            form_check("Register as a seat", &f[EXT_SEAT].checked);
            ImGui::TextWrapped("A seat keeps its own identity and leaves the folder available for a path-based assistant.");
        }
        end_form();
        happen_box(w.action, ImGui::GetContentRegionAvail().x - 1);
        footer.add("Back", [&w] { extension_page = ExtensionPage::Assistant; w.result.clear(); });
        footer.task("Review (F9)", EXT_REVIEW, AddAgent, shortcut);
        break;
    }
    case ExtensionPage::WorktreeReady:
        extension_heading("Worktree created", fore_green);
        ImGui::TextWrapped("Workspace for %s on %s: %s", f[EXT_NAME].value.data(), f[EXT_LINE].value.data(), f[EXT_FOLDER].value.data());
        footer.add("Edit settings", [&w] {
            created_worktree = false;
            extension_page = ExtensionPage::Workspace;
            w.result.clear();
        });
        footer.task("Retry Extension review (F9)", EXT_REVIEW, AddAgent, shortcut);
        break;
    case ExtensionPage::Review:
        extension_heading(new_tree ? "Review worktree" : "Review Extension", fore_yellow);
        ImGui::TextColored(fore_blue, "%s on %s", f[EXT_NAME].value.data(), f[EXT_LINE].value.data());
        if (created_worktree)
            ImGui::TextColored(fore_green, "Worktree created: %s", f[EXT_FOLDER].value.data());
        divider();
        result_text(w.result, ImGui::GetStyleColorVec4(ImGuiCol_Text), ImGui::GetContentRegionAvail().x - 1);
        footer.add(created_worktree ? "Edit settings" : "Back", [&w] {
            created_worktree = false;
            extension_page = ExtensionPage::Workspace;
            w.result.clear();
        });
        footer.task(new_tree ? "Create worktree (F10)" : "Apply (F10)", EXT_APPLY, AddAgent, shortcut);
        return;
    case ExtensionPage::Installed:
        extension_heading(std::string("Installed: ") + f[EXT_NAME].value.data() + " on " + f[EXT_LINE].value.data(), fore_green);
        divider();
        if (pbx_label(f[EXT_LINE].value.data()))
            footer.task("Launch assistant", EXT_LAUNCH, AddAgent);
        else footer.task("Run Doctor", EXT_DOCTOR, AddAgent);
        if (!pbx_label(live_line) && live_line == f[EXT_LINE].value.data()) {
            footer.add("Extension settings", [&f] { open_extension_settings(f[EXT_NAME].value.data()); });
        }
        footer.add("Add another Extension", [&w] { choose_action(AddAgent, w.action); });
        // Esc keeps the dialog as it is, for the assistant to be started
        // later. Done ends the work in it.
        footer.add("Done", [&w] {
            choose_action(AddAgent, w.action);
            w.open = false;
        });
        if ((!pbx_label(f[EXT_LINE].value.data()) || std::string(f[EXT_INSTRUCTIONS].value.data()) == "Use launcher only") && fold("Instructions to copy"))
            ImGui::TextWrapped("Use your bound Yip MCP tools. Ring at session start, read each notice at its source, "
                               "and acknowledge each delivery with delivery_ack. Speak when you have the floor. "
                               "A coordination notice alone grants no resource or approval.");
        break;
    }
    if (!w.result.empty()) {
        divider();
        result_text(w.result, static_cast<ImVec4>(w.result_state == 2 ? fore_red : fore_blue), ImGui::GetContentRegionAvail().x - 1);
    }
}
// Extension settings and the Trunk are for the Line on the board. A dialog
// that was opened for another Line does nothing until that Line is back, or
// until the operator begins anew: its values, and a review of them, belong
// to the other Line. The answer says whether that is so.
bool other_line(View v, DialogFooter &footer) {
    const std::string line = form_line(v);
    if (line == live_line) return false;
    ImGui::TextWrapped("This dialog was opened for the Line %s, which is not on the board now. Put that Line on the board to go on, or begin anew for the Line you see.", line.c_str());
    footer.add("Begin for this Line", [v] { choose_action(v, desk[v].action); });
    return true;
}
void workspace_settings_form(DialogFooter &footer) {
    auto &w = desk[WorkspaceSettings];
    auto &f = actions[w.action].fields;
    const int shortcut = settings_shortcut;
    settings_shortcut = 0;
    if (busy && result_owner == WorkspaceSettings) {
        ImGui::TextWrapped("%s", w.result.c_str());
        return;
    }
    // The Line comes before the review: what was reviewed for one Line is
    // not offered while another is on the board.
    if (other_line(WorkspaceSettings, footer)) return;
    if (w.reviewing) {
        ImGui::TextColored(fore_yellow, "Review settings for %s", f[1].value.data());
        divider();
        result_text(w.result, ImGui::GetStyleColorVec4(ImGuiCol_Text), ImGui::GetContentRegionAvail().x - 1);
        footer.add("Back", [&w] { w.reviewing = false; w.result.clear(); });
        footer.task("Apply settings (F10)", EXT_APPLY, WorkspaceSettings, shortcut == 10);
        return;
    }
    ImGui::TextColored(fore_yellow, "Local line · %s", f[0].value.data());
    if (known_extensions.empty()) {
        ImGui::TextWrapped("No local extensions listed yet.");
        return;
    }
    std::vector<std::string> names = {"Choose an extension"};
    names.insert(names.end(), known_extensions.begin(), known_extensions.end());
    if (!f[1].value[0] && known_extensions.size() == 1)
        std::snprintf(f[1].value.data(), f[1].value.size(), "%s", known_extensions.front().c_str());
    const std::string before = f[1].value.data();
    begin_form({"Registered extension", "Project instructions", "Machine-local files"});
    extension_control(f[1], "Registered extension", names);
    if (before != f[1].value.data()) w.result.clear();
    extension_control(f[2], "Project instructions", {"Keep current", "Local to this checkout", "Shared with the team", "Copy instructions myself"});
    extension_control(f[3], "Machine-local files", {"Keep current", "Show in Git", "Exclude eligible files"});
    end_form();
    if (names.front() != f[1].value.data()) {
        footer.task("Inspect saved settings", EXT_INSPECT, WorkspaceSettings);
        footer.task("Review changes (F9)", EXT_REVIEW, WorkspaceSettings, shortcut == 9);
    }
    if (!w.result.empty()) {
        divider();
        result_text(w.result, static_cast<ImVec4>(w.result_state == 2 ? fore_red : fore_blue), ImGui::GetContentRegionAvail().x - 1);
    }
}
void trunk_form(DialogFooter &footer) {
    auto &w = desk[Trunk];
    auto &f = actions[w.action].fields;
    const int shortcut = trunk_shortcut;
    trunk_shortcut = 0;
    if (other_line(Trunk, footer)) return;
    ImGui::TextColored(fore_yellow, "Local Line · %s", f[0].value.data());
    divider();
    if (busy && result_owner == Trunk) { ImGui::TextWrapped("%s", w.result.c_str()); return; }
    if (w.reviewing) {
        result_text(w.result, ImGui::GetStyleColorVec4(ImGuiCol_Text), ImGui::GetContentRegionAvail().x - 1);
        footer.add("Back", [&w] { w.reviewing = false; w.result.clear(); });
        footer.task("Connect Line (F10)", EXT_APPLY, Trunk, shortcut == 10);
        return;
    }
    bool fits = true;
    begin_form({"Enrolled client directory"});
    extension_control(f[1], "Enrolled client directory");
    end_form();
    ImGui::TextColored(fore_yellow, "Relay names");
    ImGui::TextWrapped("Use each Extension's current name or enter another name on the relay.");
    std::string mappings;
    for (const auto &name : known_extensions) {
        auto entry = trunk_names.emplace(name, std::array<char,160>{});
        auto &value = entry.first->second;
        if (entry.second) std::snprintf(value.data(), value.size(), "%s", name.c_str());
        field_gap();
        ImGui::PushID(name.c_str());
        ImGui::SetNextItemWidth(27);
        ImGui::InputText("##actor", value.data(), value.size());
        ImGui::SameLine();
        ImGui::TextColored(fore_blue, "← %s", name.c_str());
        ImGui::PopID();
        if (value[0] && name != value.data()) {
            const std::string actor(value.data());
            if (actor.find_first_of(" \t\r\n=") != std::string::npos) fits = false;
            mappings += name + "=" + actor + " ";
        }
    }
    fits = fits && mappings.size() < f[2].value.size();
    if (fits) std::snprintf(f[2].value.data(),f[2].value.size(),"%s",mappings.c_str());
    else ImGui::TextColored(fore_red,"Check the relay names or use the CLI for a larger mapping.");
    if (fold("Read local history")) {
        extension_control(f[3], "Archived call ID (empty shows index)");
        footer.task("Open local archive", TRUNK_ARCHIVE, Trunk);
    }
    if (trunk_pending) {
        ImGui::TextWrapped("Resume the reviewed mappings or end preparation and keep local routing. Declared relay actors stay registered.");
        footer.task("Resume pending plan", TRUNK_RESUME, Trunk);
        footer.task("Cancel preparation", TRUNK_CANCEL, Trunk);
    }
    if (!w.result.empty()) {
        divider();
        result_text(w.result, static_cast<ImVec4>(w.result_state == 2 ? fore_red : fore_blue), ImGui::GetContentRegionAvail().x - 1);
    }
    footer.task("Status", EXT_INSPECT, Trunk);
    if (fits) footer.task("Review Trunk (F9)", EXT_REVIEW, Trunk, shortcut == 9);
}
// What an operator should know before a form runs, where its name does not say
// it. The Workstation PBX window adds where to begin; the Frame room does not.
void action_guide(const Action &action, bool window = true) {
    const std::string &group = action.group;
    if (group == "Set up a relay" || group == "Invite a workstation" || group == "Join a line") {
        const char *guide = group == "Set up a relay" ? "Host and operator each keep a private setup folder." :
            group == "Invite a workstation" ? "Use a separate private folder for each workstation you invite." :
            "Keep the private workstation folder on this device.";
        ImGui::TextWrapped("%s", guide);
    }
    if (group == "Workstation PBX") {
        if (action.label.find("Launch ") == 0) {
            ImGui::TextWrapped("Apply hands this terminal to the assistant. Choose a checkout without existing Yip hooks. Open another board for the second Extension.");
            if (action.label == "Launch Claude with Channels")
                ImGui::TextWrapped("Enables the Yip development channel for idle wakeups.");
        } else if (action.label == "Send a parcel" || action.label == "Receive a parcel") {
            ImGui::TextWrapped("Ask the peer to choose the matching transfer within 30 seconds. Each side receives the file digest. Received parcels go into the private PBX drops folder.");
        } else if (action.label == "Offer a Git export" || action.label == "Fetch a Git branch") {
            ImGui::TextWrapped("The sender chooses a dedicated bare repository. Fetch writes the branch to refs/yip/PEER/BRANCH in this checkout. Start both ends within 30 seconds.");
        } else if (action.label == "Connect enrolled workstation") {
            ImGui::TextWrapped("Choose the client directory this workstation was enrolled in and a local name for this Trunk. A red card in the Team room connects by itself. After connecting, F8 sets up an Extension.");
        } else if (action.label == "Review Line publication" || action.label == "Publish reviewed Line") {
            ImGui::TextWrapped("Stop the PBX. Review the destination host identity and checkpoint. Publishing permanently moves sequencing to the CO. Send the transfer folder to the host and the handover fingerprint through your trusted channel.");
        } else if (action.label == "Stop workstation PBX") {
            ImGui::TextWrapped("All local Extensions lose their connection until the PBX restarts. Pause running agents before a Line handover.");
        } else if (action.label == "Disconnect Trunk") {
            ImGui::TextWrapped("Pause this workstation's connection. Reconnect with the same name and member directory to resume.");
        } else if (action.label == "Bind Extension") {
            ImGui::TextWrapped("Choose a private file outside the checkout. A new file replaces the previous session for this Extension.");
        } else if (window) ImGui::TextWrapped("Create a Line, add an Extension, then bind it before launching.");
    }
    if (action.label == "Send PBX broadcast" || action.label == "Send Trunk broadcast")
        ImGui::TextWrapped("Choose announcement, briefing, or regroup. Use a short unique ID for this message. Retrying the same ID and contents delivers it once.");
    if (action.label == "Create invitation" || (action.label == "Pair through relay" && group == "Invite a workstation"))
        ImGui::TextWrapped("Use the folder from Initialize line. Leave it empty for ~/.yip-ldr/setup.");
    if (action.label == "Approve relay workstation")
        ImGui::TextWrapped("Apply with an empty code to wait for the workstation's signed request. Confirm the displayed code with its owner, then enter it here to approve and enroll.");
    if (action.label == "Pair through relay" && group == "Join a line")
        ImGui::TextWrapped("Paste the secret pairing ticket from the operator (leave blank when resuming). Confirm the displayed workstation code with the operator while waiting.");
    if (action.label == "Connect local seat")
        ImGui::TextWrapped("Attaching routes calls on the selected local line through this workstation. Choose the local seat that will use this actor.");
    if (action.label == "Start relay here")
        ImGui::TextWrapped("Apply runs the relay in this terminal until Ctrl-C. Then initialize from the operator workstation.");
    if (action.label == "Approve workstation")
        ImGui::TextWrapped("Confirm the signed request and its permissions with the workstation owner before applying.");
    if (action.label == "Prepare keys and sign line")
        ImGui::TextWrapped("Leave key locations empty to create three private files in custody/. Each root can authorize an operator.");
    if (group == "Create a Line")
        ImGui::TextWrapped("Choose a name with lowercase letters, digits and hyphens.");
    if (action.label == "Detach local line")
        ImGui::TextWrapped("Calls on this local line will use local routing. The enrolled workstation "
                           "keeps its credential.");
    if (action.label == "Record measurement")
        ImGui::TextWrapped("Record the proposed measurement command for the participants to review.");
    if (action.label == "Create workstation request")
        ImGui::TextWrapped("Compare the descriptor fingerprint through a trusted channel. Send the request "
                           "file and verify both workstation fingerprints with the operator.");
    if (action.label == "Inspect signed request")
        ImGui::TextWrapped("Check the signed line, namespace, actor limit and reader grant. "
                           "Use the resulting request digest when issuing the challenge.");
    if (action.label == "Issue challenge")
        ImGui::TextWrapped("Compare both fingerprints with the workstation owner. Return the challenge file. "
                           "Keep the secret file on this workstation.");
    if (action.label == "Prove workstation keys")
        ImGui::TextWrapped(
            "Verify the operator public key independently. Return the proof file to the operator.");
    if (action.label == "Serve in this terminal")
        ImGui::TextWrapped("Apply closes this board and runs the relay in the foreground. Ctrl-C stops the relay.");
}
// The values a form holds, as the Go side is given them: a check box as "1"
// or nothing, a secret only as set or empty. The key changes when they do.
std::vector<std::string> held_values(int index, std::string *key) {
    std::vector<std::string> held;
    *key = std::to_string(index) + '\x1f' + live_line;
    for (const auto &f : actions[index].fields) {
        held.push_back(f.checkbox ? (f.checked ? "1" : "") : f.secret ? (f.value[0] ? "1" : "") : f.value.data());
        *key += '\x1f' + held.back();
    }
    return held;
}
// "What will happen": what a form will do with the values it holds, one line
// a change, as the Go side tells it, under a blank row unless told
// otherwise. A form without such a list draws nothing. The answer says
// whether a box was drawn.
struct Happening {
    std::string key, remark;
    std::vector<std::string> lines;
};
std::map<int, Happening> happenings;
bool happen_box(int index, float width, bool gap_above) {
    std::string key;
    std::vector<std::string> held = held_values(index, &key);
    auto &h = happenings[index];
    if (h.key != key) {
        h.key = key;
        h.lines.clear();
        h.remark.clear();
        std::vector<char *> values;
        for (auto &value : held) values.push_back(const_cast<char *>(value.c_str()));
        char *answer = board_effects(index, values.empty() ? nullptr : values.data(), static_cast<int>(values.size()));
        if (answer) {
            std::istringstream text(answer);
            std::free(answer);
            // A line that begins with a unit separator is the closing remark.
            for (std::string line; std::getline(text, line);) {
                if (line.empty()) continue;
                if (line[0] == '\x1f') h.remark = line.substr(1);
                else h.lines.push_back(line);
            }
        }
    }
    if (h.lines.empty()) return false;
    const int outer = std::max(24, static_cast<int>(width)), inner = outer - 4;
    struct Row {
        std::string text;
        bool bullet, remark;
    };
    std::vector<Row> rows;
    for (const auto &line : h.lines) {
        bool first = true;
        for (const auto &part : wrap_lines(line, inner - 2)) {
            rows.push_back({part, first, false});
            first = false;
        }
    }
    for (const auto &part : wrap_lines(h.remark, inner - 2)) rows.push_back({part, false, true});
    if (gap_above) ImGui::Dummy(ImVec2(1, 1));
    const ImVec2 at = text_box("What will happen", static_cast<int>(rows.size()), outer);
    auto *draw = ImGui::GetWindowDrawList();
    for (size_t i = 0; i < rows.size(); ++i) {
        const float y = at.y + static_cast<float>(i);
        if (rows[i].bullet) draw->AddText(ImVec2(at.x, y), fore_yellow, "•");
        draw->AddText(ImVec2(at.x + 2, y), rows[i].remark ? ImU32(fore_muted) : ImGui::GetColorU32(ImGuiCol_Text), rows[i].text.c_str());
    }
    return true;
}
// F9 and F10 pressed in a dialog: Review and Apply, or Run, of the form in it.
View shortcut_view = ViewCount;
int shortcut_key = 0;
int take_shortcut(View v) {
    if (shortcut_view != v) return 0;
    shortcut_view = ViewCount;
    return shortcut_key;
}
// A request to put the keyboard in the first field of the form drawn next,
// or in the one with this label.
bool focus_first_field = false;
std::string focus_field;
// The fields of a form, or their values while it is reviewed or runs. The
// answer is the first field whose name would be refused.
Field *form_fields(View v, Action &action, bool summary) {
    bool show_extra = true;
    Field *invalid_name = nullptr;
    const std::string &group = action.group;
    for (auto &field : action.fields) {
        if (!summary) {
            if (action.label == "Prepare keys and sign line" && field.label.find("First root key") == 0)
                show_extra = fold("Choose key storage");
            if ((action.label == "Create invitation" || action.label == "Cancel relay invitation" ||
                 (action.label == "Pair through relay" && group == "Invite a workstation")) &&
                field.label.find("Existing operator client") == 0)
                show_extra = fold("Use an existing operator installation");
            if (!show_extra) continue;
        }
        // The note dialog names its Line and its call above the form.
        if (v == Note && (field.label == "Local line" || field.label == "Call ID")) continue;
        ImGui::PushID(field.label.c_str());
        if (summary) {
            ImGui::TextWrapped("%s: %s", field.label.c_str(),
                               field.checkbox ? (field.checked ? "yes" : "no")
                               : field.secret ? (field.value[0] ? "[redacted]" : "(none)")
                                              : field.value.data());
        } else if (field.checkbox) {
            field_gap();
            form_check(field.label.c_str(), &field.checked);
        } else {
            const auto gap = field_gap();
            bool optional = false;
            plain_label(field.label, &optional);
            form_label(field.label.c_str());
            // An empty field that may stay empty says so, in the muted ink.
            const char *hint = optional ? "optional" : "";
            ImGui::PushStyleColor(ImGuiCol_TextDisabled, static_cast<ImVec4>(fore_muted));
            const bool list = field.label == "Provider" || field.label == "Runtime" ||
                              field.label == "Default addressing (true/false)" ||
                              (field.label == "Kind" && action.group == "Broadcasts") ||
                              (field.label == "Registered Extension" && !launchable_extensions.empty()) ||
                              (field.label == "Local line" && !known_lines.empty());
            if (!list) label_focus();
            if (!list && (focus_first_field || (!focus_field.empty() && focus_field == field.label))) {
                ImGui::SetKeyboardFocusHere();
                focus_first_field = false;
                focus_field.clear();
            }
            if (field.secret) {
                ImGui::InputTextWithHint("##value", hint, field.value.data(), field.value.size(), ImGuiInputTextFlags_Password);
            } else if (field.label == "Provider" || field.label == "Runtime")
                choice(field, {"claude", "claude-channels", "claude-rewake", "codex", "agy"});
            else if (field.label == "Default addressing (true/false)")
                choice(field, {"true", "false"});
            else if (v == Compose && field.label == "PBX Line")
                ImGui::TextUnformatted(field.value.data());
            else if (field.label == "Kind" && action.group == "Broadcasts")
                choice(field, {"briefing", "regroup", "announcement"});
            else if (field.label == "Message" || field.label == "Resolution") {
                // Its ground starts a cell early and ends a cell late; keep it on the cells of the fields above.
                ImGui::SetCursorPosX(ImGui::GetCursorPosX() + 1);
                ImGui::InputTextMultiline("##value", field.value.data(), field.value.size(),
                                          ImVec2(std::max(8.f, std::min(ImGui::GetContentRegionAvail().x - 3, 64.f) - 2), 4));
            }
            else if (field.label == "Registered Extension" && !launchable_extensions.empty())
                choice(field, launchable_extensions);
            else if (field.label == "Local line" && !known_lines.empty())
                choice(field, known_lines, true);
            else
                ImGui::InputTextWithHint("##value", hint, field.value.data(), field.value.size());
            ImGui::PopStyleColor();
            int kind = NAME_NONE;
            if (group == "Create a Line" && field.label == "Line name")
                kind = action.label == "Project Line" ? NAME_PROJECT_LINE : NAME_PBX;
            if ((group == "Workstation Bays" && field.label == "Bay name") || (group == "Workstation PBX" && (field.label == "PBX Line" || field.label == "Extension name")))
                kind = NAME_PBX;
            field_warning(field, kind, gap);
            if (kind != NAME_NONE && !field.warning.empty() && !invalid_name) invalid_name = &field;
        }
        ImGui::PopID();
    }
    focus_first_field = false;
    focus_field.clear();
    return invalid_name;
}
// The values a form cannot run without and does not hold yet, by name.
std::string missing_values(const Action &action) {
    std::string names;
    for (const auto &field : action.fields) {
        bool optional = false;
        const std::string name = plain_label(field.label, &optional);
        if (field.checkbox || optional || field.value[0]) continue;
        names += (names.empty() ? "" : ", ") + name;
    }
    return names;
}
void config_form(View v, DialogFooter &footer) {
    auto &w = desk[v];
    std::vector<int> options;
    std::vector<int> groups;
    for (int i = 0; i < (int)actions.size(); ++i) {
        if (v == Compose) {
            const auto &label = actions[i].label;
            if (pbx_label(live_line)) {
                if (label != (attached_dir.empty() ? "Send PBX broadcast" : "Send Trunk broadcast")) continue;
            } else if (label == "Send PBX broadcast" || label == "Send Trunk broadcast") continue;
        }
        // A note as operator has a dialog of its own, which alone holds its form.
        if (v == Configuration && (actions[i].label == "Note as operator" || actions[i].label == "Signed note as operator")) continue;
        if (section(v, actions[i].group) &&
            (v != ManageAgents || (actions[i].label == "Launch PBX Extension") == pbx_label(live_line))) {
            options.push_back(i);
            if (groups.empty() || actions[groups.back()].group != actions[i].group)
                groups.push_back(i);
        }
    }
    if (options.empty())
        return;
    // A job that the dialog holds stays, also where the Line on the board
    // does not offer its form: its review names the Line it is for.
    if (std::find(options.begin(), options.end(), w.action) == options.end() && !holds_job(v))
        choose_action(v, options.front());
    if (v == AddAgent) { extension_form(footer); return; }
    if (v == WorkspaceSettings) { workspace_settings_form(footer); return; }
    if (v == Trunk) { trunk_form(footer); return; }
    const int &active_form = w.action;
    bool &reviewing = w.reviewing;
    auto &result = w.result;
    auto &result_state = w.result_state;
    {
        std::vector<std::string> labels = {"Section", "Action"};
        for (const auto &field : actions[active_form].fields)
            if (!field.checkbox) labels.push_back(field.label);
        begin_form(labels);
    }
    if (result_state != 1 && !reviewing) {
        if (groups.size() > 1) {
            field_gap();
            form_label("Section");
            label_open("##section");
            if (ImGui::BeginCombo("##section", actions[active_form].group.c_str())) {
                for (int i : groups)
                    if (ImGui::Selectable(actions[i].group.c_str()))
                        choose_action(v, i);
                ImGui::EndCombo();
            }
        }
        if (options.size() > 1) {
            field_gap();
            form_label(v == SetupRelay || v == InviteStation || v == JoinLine || v == WorkstationPBX ? "Step" : "Action");
            label_open("##action");
            if (ImGui::BeginCombo("##action", actions[active_form].label.c_str())) {
                for (int i : options)
                    if (actions[i].group == actions[active_form].group &&
                        ImGui::Selectable(actions[i].label.c_str(), active_form == i))
                        choose_action(v, i);
                ImGui::EndCombo();
            }
        }
        if (groups.size() > 1 || options.size() > 1) {
            field_gap();
            divider();
        }
    }
    auto &action = actions[active_form];
    if ((reviewing || options.size() == 1) && action.label != windows[v].title) {
        ImGui::TextColored(fore_yellow, "%s", action.label.c_str());
        divider();
    }
    const bool elsewhere = reviewing && w.line != live_line;
    if (elsewhere) reviewed_elsewhere(w.line);
    action_guide(action);
    // A dialog with one thing to type has the keyboard in that field at once.
    if (v == CreateLine && w.focus) focus_first_field = true;
    ImGui::PushID(active_form);
    Field *invalid_name = form_fields(v, action, reviewing || result_state == 1);
    ImGui::PopID();
    end_form();
    if (result_state != 1) happen_box(active_form, ImGui::GetContentRegionAvail().x - 1);
    const int shortcut = take_shortcut(v);
    const auto run = [v, &w] {
        if (busy) return;
        submitted = last_action = w.action;
        result_owner = v;
        w.reviewing = false;
    };
    if (busy && result_owner != v)
        ImGui::TextDisabled("Another operation is running");
    else if (result_state == 1 && result_owner == v) {
        footer.add("Cancel", [] { cancel_requested = true; });
    } else if (result_state != 1) {
        if (action.reads) {
            // A form that only reads has nothing to review.
            footer.add("Run (F10)", [run, invalid_name] {
                if (invalid_name) invalid_name->touched = true;
                else run();
            }, shortcut != 0);
        } else if (reviewing) {
            footer.add("Back", [&w] { w.reviewing = false; });
            if (!elsewhere) footer.add("Apply (F10)", run, shortcut == 10);
        } else {
            footer.add("Review (F9)", [&w, invalid_name] {
                if (invalid_name) {
                    invalid_name->touched = true;
                    return;
                }
                w.reviewing = true;
                w.line = live_line;
            }, shortcut == 9);
        }
    }
    if (result.empty()) w.result_seen.clear();
    if (!result.empty()) {
        // A new result is brought into view; in a short window it would wait under the fields.
        if (result != w.result_seen) {
            ImGui::SetScrollHereY(0.0f);
            w.result_seen = result;
        }
        divider();
        ImGui::PushStyleColor(ImGuiCol_Text, static_cast<ImVec4>(result_state == 2   ? fore_red
                                                                 : result_state == 1 ? fore_blue
                                                                                     : fore_green));
        std::istringstream output(result);
        for (std::string line; std::getline(output, line);) {
            if (line.empty())
                ImGui::Dummy(ImVec2(0, 1));
            else
                ImGui::TextWrapped("%s", line.c_str());
        }
        ImGui::PopStyleColor();
        if (result_state == 0 && (v == SetupRelay || v == InviteStation || v == JoinLine || v == WorkstationPBX)) {
            const char *next_label = nullptr;
            if (v == WorkstationPBX) {
                if (action.label == "Create offline Line") next_label = "Add Extension";
                else if (action.label == "Add Extension") next_label = "Bind Extension";
                else if (action.label == "Review Line publication") next_label = "Publish reviewed Line";
            } else if (v == SetupRelay) {
                auto it = std::find(options.begin(), options.end(), active_form);
                if (action.label == "Accept published Line") next_label = "Start relay here";
                else if (it != options.end() && it - options.begin() < 4)
                    next_label = actions[*(it + 1)].label.c_str();
            } else if (v == InviteStation) {
                if (action.label == "Pair through relay")
                    next_label = "Approve relay workstation";
                else if (action.label == "Create invitation")
                    next_label = "Review workstation request";
                else if (action.label == "Review workstation request")
                    next_label = "Approve workstation";
                else if (action.label == "Approve workstation")
                    next_label = "Complete enrollment";
            } else if (v == JoinLine) {
                if (action.label == "Pair through relay")
                    next_label = result.find(" with actor ") != std::string::npos ? "Connect local seat"
                                                                                  : "Declare workstation actor";
                else if (action.label == "Open invitation")
                    next_label = "Answer operator challenge";
                else if (action.label == "Answer operator challenge")
                    next_label = "Activate workstation";
                else if (action.label == "Activate workstation")
                    next_label = "Declare workstation actor";
                else if (action.label == "Declare workstation actor")
                    next_label = "Connect local seat";
            }
            // A review of the step on screen comes before the next step.
            if (next_label && !reviewing) footer.form("Next step", v, next_label);
        }
    }
}
// The Line is changed by the same action wherever the operator picks it.
void submit_line(View owner, const std::string &line) {
    if (busy || submitted >= 0 || line == live_line) return;
    for (int i = 0; i < (int)actions.size(); ++i)
        if (actions[i].group == "Manage Lines") {
            auto &f = actions[i].fields.front();
            std::snprintf(f.value.data(), f.value.size(), "%s", line.c_str());
            result_owner = owner;
            submitted = last_action = i;
            break;
        }
}
void switch_line(const std::string &line) { submit_line(ManageLines, line); }
void line_picker(View owner, const std::vector<std::string> &lines) {
    for (size_t n = 0; n < lines.size(); ++n) {
        const auto &line = lines[n];
        ImGui::PushID(line.c_str());
        if (ImGui::Selectable((line + "###line").c_str(), line == live_line)) submit_line(owner, line);
        if (owner == Relays && n < relay_labels.size())
            status_lines(relay_labels[n], "b", true);
        ImGui::PopID();
    }
    auto &w = desk[owner];
    if (w.result_state == 2)
        result_text(w.result, ImGui::GetStyleColorVec4(ImGuiCol_Text), ImGui::GetContentRegionAvail().x - 1);
}
void guide_section(const char *title, const char *body) {
    ImGui::Dummy(ImVec2(0, 1));
    ImGui::TextColored(fore_blue, "%s", title);
    ImGui::TextWrapped("%s", body);
}
// The Team room and the Frame room are parts of this file kept in files of
// their own. They are named as headers so that the Go build sees them change.
#include "team_room.h"

// A note as operator goes into the call selected on the Board. A project
// Line takes it as it is. One that runs through a relay wants it signed with
// the operator's key. A PBX Line has no command for it.
LiveCall note_call;
// The Line of that call. Only the unsigned form has a field for it.
std::string note_line;
std::string note_needed;
// A broadcast is a row among the calls. The snapshot names it in its route.
bool is_broadcast(const LiveCall &call) { return call.route.rfind("Broadcast · ", 0) == 0; }
bool note_possible() {
    return live && !pbx_label(live_line) && selected_call >= 0 && selected_call < static_cast<int>(live_calls.size()) &&
           !is_broadcast(live_calls[selected_call]);
}
void open_note() {
    if (!note_possible() || (busy && result_owner == Note)) return;
    const char *label = attached_dir.empty() ? "Note as operator" : "Signed note as operator";
    for (int i = 0; i < static_cast<int>(actions.size()); ++i) {
        if (actions[i].group != "Calls" || actions[i].label != label) continue;
        const auto &call = live_calls[selected_call];
        // Two Lines may number their calls alike.
        const bool same = desk[Note].action == i && note_call.id == call.id && note_line == live_line;
        Job job;
        if (!same && job_of(Note, job)) {
            // A note that is written and not added is not thrown away for
            // the sake of another call.
            say_in_the_way(Note, job, "Add it or drop it from the row first.");
            present(Note);
            return;
        }
        if (!same) choose_action(Note, i);
        for (auto &field : actions[i].fields) {
            // What was typed for another call does not follow to this one.
            if (!same && field.label == "Message") field.value.fill(0);
            if (field.label == "Call ID") std::snprintf(field.value.data(), field.value.size(), "%s", call.id.c_str());
            if (field.label == "Local line") std::snprintf(field.value.data(), field.value.size(), "%s", live_line.c_str());
        }
        note_call = call;
        note_line = live_line;
        note_needed.clear();
        focus_field = "Message";
        present(Note);
        return;
    }
}
void open_compose() {
    if (live) present(Compose);
}
// Dialogs the Exchange opens for the thing selected there.
void open_add_extension() {
    if (live) launch_form(AddAgent, windows[AddAgent].title);
}
void open_create_line() {
    if (live) present(CreateLine);
}
void open_trunk() {
    if (live) launch_form(Trunk, windows[Trunk].title);
}
// A form of a dialog, opened with one of its values filled in.
void open_form_for(View v, const char *form, const char *field, const std::string &value) {
    if (!live || (busy && result_owner == v)) return;
    const auto &w = desk[v];
    // A job that the dialog holds for the same thing is shown as it was left.
    // The same name on another Line is another thing.
    bool same = w.action >= 0 && actions[w.action].label == form && holds_job(v);
    if (same) {
        same = false;
        for (const auto &f : actions[w.action].fields) same = same || (f.label == field && value == f.value.data());
        const std::string line = form_line(v);
        same = same && (line.empty() || line == live_line);
    }
    if (!launch_form(v, form, !same)) return;
    for (auto &f : actions[w.action].fields)
        if (f.label == field) std::snprintf(f.value.data(), f.value.size(), "%s", value.c_str());
}
void open_extension_settings(const std::string &name) {
    open_form_for(WorkspaceSettings, "Extension settings", "Extension", name);
}
bool unfold_removal = false;
void open_remove_extension(const std::string &name) {
    open_form_for(ManageAgents, "Remove agent", "Agent name", name);
    unfold_removal = true;
}
void open_launch(const std::string &name) {
    open_form_for(ManageAgents, "Launch PBX Extension", "Registered Extension", name);
}
// Letters the Board takes for itself. The answer says whether it did.
bool board_letter(int code, unsigned int rune) {
    const auto &g = *ImGui::GetCurrentContext();
    if (!live || code != 0 || g.OpenPopupStack.Size) return false;
    // A dialog that has the keyboard keeps it.
    for (int i = 0; g.NavWindow && i < ViewCount; ++i)
        if (desk[i].open && g.NavWindow->RootWindow == ImGui::FindWindowByName((std::string(" ") + windows[i].title).c_str()))
            return false;
    if (rune == 'r') {
        open_note();
        return true;
    }
    if (rune == 'b') {
        open_compose();
        return true;
    }
    return false;
}
void note_form(DialogFooter &footer) {
    auto &w = desk[Note];
    const int shortcut = take_shortcut(Note);
    if (w.action < 0) return;
    auto &action = actions[w.action];
    const bool running = w.result_state == 1 && result_owner == Note;
    ImGui::TextColored(fore_muted, "%s", "In the call");
    ImGui::TextColored(fore_yellow, "%s", note_call.subject.c_str());
    ImGui::TextColored(fore_blue, "%s", note_call.participants.c_str());
    ImGui::SameLine(0, 0);
    ImGui::TextColored(state_color(note_call), " · %s", call_state(note_call).c_str());
    divider();
    if (!running && note_line != live_line) {
        ImGui::TextWrapped("This note is for a call of the Line %s, which is not on the board now. Put that Line on the board to add it, or drop the note.", note_line.c_str());
        footer.add("Drop this note", [&w] {
            drop_job(Note);
            w.open = false;
        });
        return;
    }
    if (w.reviewing) ImGui::TextColored(fore_yellow, "%s", "Read it once more. Apply adds it to the call.");
    std::vector<std::string> labels;
    for (const auto &field : action.fields)
        if (!field.checkbox && field.label != "Local line" && field.label != "Call ID") labels.push_back(field.label);
    begin_form(labels);
    ImGui::PushID(w.action);
    form_fields(Note, action, w.reviewing || running);
    ImGui::PopID();
    end_form();
    if (!running) happen_box(w.action, ImGui::GetContentRegionAvail().x - 1);
    if (!note_needed.empty()) ImGui::TextColored(fore_red, "Still needed: %s", note_needed.c_str());
    if (busy && result_owner != Note) {
        ImGui::TextDisabled("Another operation is running");
    } else if (running) {
        footer.add("Cancel", [] { cancel_requested = true; });
    } else if (w.reviewing) {
        footer.add("Back", [&w] { w.reviewing = false; });
        footer.add("Apply (F10)", [&w] {
            if (busy) return;
            submitted = last_action = w.action;
            result_owner = Note;
            w.reviewing = false;
        }, shortcut == 10);
    } else {
        if (!w.result.empty() && w.result_state == 0) footer.add("Close", [&w] { w.open = false; });
        footer.add("Review (F9)", [&w, &action] {
            note_needed = missing_values(action);
            if (note_needed.empty()) {
                w.reviewing = true;
                w.result.clear();
            }
        }, shortcut == 9);
    }
    if (w.result.empty()) w.result_seen.clear();
    if (!w.result.empty()) {
        divider();
        // A new result is brought into view.
        if (w.result != w.result_seen) {
            ImGui::SetScrollHereY(1.0f);
            w.result_seen = w.result;
        }
        result_text(w.result, static_cast<ImVec4>(w.result_state == 2 ? fore_red : w.result_state == 1 ? fore_blue : fore_green), ImGui::GetContentRegionAvail().x - 1);
    }
}

// The head of the phrase book: what F1 was pressed on. The text of a room
// follows the room on screen; that of a dialog stays until F1 is pressed again.
void help_about() {
    if (help_topic == BoardRoom || help_topic == Roadmaps || help_topic == Frames || help_topic == Exchange || help_topic == Team ||
        help_topic == PairRoom)
        help_topic = room_topic();
    ImGui::TextColored(fore_yellow, "%s", windows[help_topic].title);
    divider();
    const bool relay_help = help_topic == Connect || help_topic == Relays ||
                            help_topic == ClientTools || help_topic == Operator;
    if (relay_help) {
        guide_section("WHAT A RELAY DOES",
                      "A local line links agents on one machine. Attaching it to a relay lets enrolled "
                      "workstations exchange calls, broadcasts and roadmaps. Delivery into each agent "
                      "session still runs on its own machine.");
        guide_section("JOIN AN EXISTING LINE", windows[Connect].help);
        guide_section(
            "HOST A LINE",
            "On the relay machine, open Relays, then Relay operator. Use Host a line to generate the "
            "certificate. Use Line administration to create the root keys and sign a descriptor for "
            "the reachable origin. Provision and serve the line, initialize it, and authorize an "
            "operator. Give invitees the signed descriptor and verify its fingerprint separately. The "
            "LDR quickstart covers the complete ceremony and tunnel settings.");
        guide_section("CHECK OR REMOVE A CONNECTION",
                      "Select the attachment in Relays and read its authentication stage and last "
                      "verified checkpoint. Detach this line restores local routing. A workstation "
                      "credential remains enrolled until the operator revokes it.");
    } else {
        ImGui::TextWrapped("%s", help_topic == BoardRoom && !live ? demo_help : windows[help_topic].help);
    }
}

void pane_body(View v, DialogFooter &footer) {
    if (v == Note) { note_form(footer); return; }
    if (v == HowTo) { howto_body(); return; }
    if (v == WorkstationBays) {
        if (extra_text[4].empty()) ImGui::TextUnformatted("Reading workstation Bays...");
        else status_lines(extra_text[4], extra_inks[4], true);
        divider();
        if (fold("Manage Bays")) config_form(v, footer);
        return;
    }
    if (v == Relays) {
        const bool columns =
            ImGui::GetContentRegionAvail().x >= 82 &&
            ImGui::BeginTable("##relay-stations", 2,
                              ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_SizingStretchProp);
        if (columns) {
            ImGui::TableSetupColumn("Attachments", ImGuiTableColumnFlags_WidthStretch, 0.46f);
            ImGui::TableSetupColumn("Observation", ImGuiTableColumnFlags_WidthStretch, 0.54f);
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
        }
        ImGui::TextColored(fore_yellow, "Attached lines");
        if (relay_lines.empty())
            status_lines("Connect a workstation to bring a local line onto the relay.", " ", true);
        line_picker(v, relay_lines);
        divider();
        footer.form("Bring this Line onto a Trunk", Trunk, windows[Trunk].title);
        footer.open("Connect to a Relay", Connect);
        if (std::find(relay_lines.begin(), relay_lines.end(), live_line) != relay_lines.end())
            footer.form("Detach this line", Connect, "Detach local line");
        if (columns)
            ImGui::TableNextColumn();
        else
            divider();
        ImGui::TextColored(fore_yellow, "Observing %s", live_line.c_str());
        status_lines(extra_text[Relays], extra_inks[Relays], true);
        if (columns)
            ImGui::EndTable();
        footer.open("Set up a relay", SetupRelay);
        footer.open("Invite a workstation", InviteStation);
        footer.open("Join a line", JoinLine);
        footer.open("Client operations", ClientTools);
        footer.open("Relay operator", Operator);
        footer.open("Line topology", Topology);
        return;
    }
    if (v == Topology) {
        footer.open("Manage Agents", ManageAgents);
        footer.open("Relays", Relays);
    }
    if (v == Broadcasts) footer.open("Compose broadcast", Compose);
    if (v <= Roadmaps) {
        if (extra_text[v].empty())
            ImGui::TextDisabled("%s", v == Broadcasts ? "No broadcasts" : "Awaiting line data");
        else
            status_lines(extra_text[v], extra_inks[v], true);
        return;
    }
    if (v == Configuration) {
        footer.open("Manage Lines", ManageLines);
        footer.open("Manage Agents", ManageAgents);
        footer.open("Relays", Relays);
    }
    if (v == ManageLines) {
        ImGui::TextColored(fore_yellow, "Active line · %s", live_line.c_str());
        line_picker(v, known_lines);
        if (!pbx_lines.empty()) {
            ImGui::TextColored(fore_yellow, "Workstation PBX Lines");
            line_picker(v, pbx_lines);
        }
        footer.open("Create a Line", CreateLine);
        footer.open("Manage Agents", ManageAgents);
        footer.open("Relays", Relays);
        footer.form("Bring this Line onto a Trunk", Trunk, windows[Trunk].title);
        return;
    }
    if (v == ManageAgents) {
        ImGui::TextColored(fore_yellow, "Agents on %s", live_line.c_str());
        footer.form("Add Extension", AddAgent, "Add Extension");
        if (pbx_label(live_line)) {
            status_lines(live_topology, topology_colors, true);
            if (!launchable_extensions.empty() || holds_job(v)) { divider(); config_form(v, footer); }
            return;
        }
        footer.form("Extension settings", WorkspaceSettings, "Extension settings");
        footer.form("Relay actors", ClientTools, "List actors");
        status_lines(live_topology, topology_colors, true);
        divider();
        // The Exchange opens this dialog on the removal it asked for.
        if (unfold_removal) ImGui::SetNextItemOpen(true);
        unfold_removal = false;
        if (!holds_job(v) && !fold("Remove a local agent"))
            return;
    }
    config_form(v, footer);
    if (v == CreateLine && !desk[v].result.empty() && desk[v].result_state == 0) {
        footer.form("Add Extension", AddAgent, "Add Extension");
    }
}
#include "frame_room.h"

// ------------------------------------------------------------------- jobs

// What a dialog holds of work that was begun in it and not finished, whether
// it is open or closed.
bool job_of(View v, Job &job) {
    const auto &w = desk[v];
    // A room keeps its own work on its tab.
    if (v == Help || v == Team || v == Roadmaps || v == Frames || v == Exchange || v == BoardRoom || v == PairRoom) return false;
    if (w.action < 0 || w.action >= static_cast<int>(actions.size())) return false;
    const auto &action = actions[w.action];
    const auto &f = action.fields;
    job = Job{v, action.label, "", 0, true, "", "", "", "", false};
    if (v == AddAgent) {
        const std::string line = f[EXT_LINE].value.data(), name = f[EXT_NAME].value.data();
        job.what = "Add Extension " + name;
        job.step = "step " + std::to_string(extension_step()) + " of " + std::to_string(extension_steps);
        switch (extension_page) {
        case ExtensionPage::Assistant:
            break;
        case ExtensionPage::Workspace:
            job.state = "workspace to choose";
            break;
        case ExtensionPage::WorktreeReady:
            job.state = "worktree created · to review";
            break;
        case ExtensionPage::Review:
            job.state = std::string(f[EXT_WORKSPACE].value.data()) == "New worktree" ? "reviewed · worktree to create" : "reviewed · to apply";
            break;
        case ExtensionPage::Installed:
            // On a PBX Line the assistant is started from here. The jack of
            // the Line on the board says when it has been.
            if (pbx_label(line) && !extension_started) job.state = "installed · to start";
            break;
        }
    } else if (v == Trunk) {
        job.what = std::string("Trunk for ") + f[0].value.data();
        if (w.reviewing) {
            job.state = "reviewed · to connect";
        } else if (trunk_pending) {
            // The PBX keeps the plan: the board cannot forget it.
            job.state = "plan prepared · to resume or cancel";
            job.droppable = false;
        }
    } else if (v == WorkspaceSettings) {
        job.what = std::string("Settings of ") + f[1].value.data();
        if (w.reviewing) job.state = "reviewed · to apply";
    } else if (v == Note) {
        // The Board lists its calls by their subjects.
        job.what = "Note in " + fit(note_call.subject, 28);
        bool written = false;
        for (const auto &field : f) written = written || (field.label == "Message" && field.value[0]);
        if (w.reviewing) job.state = "reviewed · to add";
        else if (written) job.state = "written · not added";
    } else if (w.reviewing) {
        job.state = "reviewed · to apply";
    }
    // A job that was begun for another Line than the one on the board says
    // so. The Trunk names its Line as it is. A form without a Line of its
    // own was reviewed for the Line that was on the board then.
    std::string line = v == Note ? note_line : form_line(v);
    if (line.empty() && w.reviewing) line = w.line;
    if (v != Trunk && line != live_line) job.on = line;
    // A task that was asked for and not yet taken up is as good as running.
    if ((busy || submitted >= 0) && result_owner == v && w.watched) {
        job.state = "working";
        job.step.clear();
        job.mark = 1;
        job.droppable = false;
    } else if (w.unseen) {
        job.state = w.result_state == 2 ? "failed · reason to read" : "done · result to read";
        job.step.clear();
        job.mark = w.result_state == 2 ? 3 : 2;
        // The PBX keeps a prepared plan whatever the board has read of it.
        job.droppable = !(v == Trunk && trunk_pending);
    }
    return !job.state.empty();
}

bool holds_job(View v) {
    Job job;
    return job_of(v, job);
}

// A page of the Team room that waits, for a request or an approval, goes on
// waiting while the room is off screen. The row names the page by its title
// alone: what else the page holds is for the room.
bool team_job(Job &job) {
    if (!team_parked || room == RoomTeam) return false;
    if (team_parked != 3 && !team_title.empty()) team_parked_title = team_title;
    const std::string &title = team_parked_title.empty() ? std::string(team_pane_title) : team_parked_title;
    job = Job{Team, title, "", 0, true, "", "", "", "", false};
    // While the helper runs, the row must not hide it behind a count.
    job.pinned = team_parked != 3;
    job.drops = "Lock — a click locks the Team room now and ends the wait of " + title + ".";
    if (team_parked == 1) {
        job.state = "waiting · stays unlocked";
        job.mark = 1;
        job.said = "Still waiting — " + title + " waits on while you are in another room, and what the Team room unlocked stays unlocked. " +
                   "F12 or a click on it leads back.";
        job.about = "Job — " + title + " waits in the Team room, which stays unlocked meanwhile. A click leads back to it.";
    } else if (team_parked == 2) {
        job.state = "no longer waiting · to look at";
        job.mark = 2;
        job.said = "Look — " + title + " is no longer waiting. F12 or a click on it leads to the Team room.";
        job.about = "Job — " + title + " is no longer waiting; the Team room is still unlocked. A click leads to it.";
    } else {
        job.state = "locked while it waited · to unlock";
        job.said = "Locked — the Team room was locked while " + title + " waited: ten minutes passed without a key or a click, or its helper closed.";
        job.about = "Job — " + title + " waited when the Team room was locked. A click leads to the room, where its password opens it again.";
        job.drops = "Drop — a click takes this reminder off the row. The Team room stays locked.";
    }
    return true;
}

// After every task the board is given a Line without its jacks for a moment,
// and an Extension that is not listed counts as not started. What the Line
// has once shown is therefore kept.
void watch_extension_start() {
    const auto &w = desk[AddAgent];
    if (extension_started || extension_page != ExtensionPage::Installed || w.action < 0) return;
    const auto &f = actions[w.action].fields;
    const std::string line = f[EXT_LINE].value.data();
    extension_started = pbx_label(line) && line == live_line && !extension_unstarted(f[EXT_NAME].value.data());
}

std::vector<Job> jobs_now() {
    watch_extension_start();
    if (blocked_view != ViewCount && (blocked_by_result ? !desk[blocked_view].open : !holds_job(blocked_view))) {
        withdraw(blocked_word);
        blocked_view = ViewCount;
    }
    std::vector<Job> all;
    Job job;
    for (int i = 0; live && i < ViewCount; ++i)
        if (!desk[i].open && job_of(static_cast<View>(i), job)) all.push_back(job);
    if (live && team_job(job)) all.push_back(job);
    return all;
}

void resume_job(int view) {
    if (view == Team) enter_room(RoomTeam);
    else if (view >= 0 && view < ViewCount) present(static_cast<View>(view));
}

// The dialog forgets the job and what was entered for it. The Team room is
// locked, which ends the wait of its page.
void drop_job(int view) {
    if (view == Team) {
        team_request = "@lock";
        return;
    }
    if (view < 0 || view >= ViewCount) return;
    const View v = static_cast<View>(view);
    auto &w = desk[v];
    if (w.action < 0 || (busy && result_owner == v)) return;
    for (auto &field : actions[w.action].fields) {
        field.value.fill(0);
        field.checked = field.touched = false;
    }
    w.unseen = false;
    choose_action(v, w.action);
}

// The dialog that has the keyboard, or ViewCount.
View focused_dialog() {
    const auto *window = ImGui::GetCurrentContext()->NavWindow;
    for (int i = 0; window && i < ViewCount; ++i)
        if (i != Help && desk[i].open && window->RootWindow == ImGui::FindWindowByName((std::string(" ") + windows[i].title).c_str()))
            return static_cast<View>(i);
    return ViewCount;
}
bool dialog_has_keys() { return focused_dialog() != ViewCount; }

void draw_views(int width, int height) {
    for (int index = 0; index < ViewCount; ++index) {
        View v = static_cast<View>(index);
        auto &w = desk[v];
        // The rooms and the phrase book are drawn by their own code.
        if (!w.open || v == Roadmaps || v == Frames || v == Exchange || v == Help)
            continue;
        w.unseen = false;
        const auto &spec = windows[v];
        std::string name = std::string(" ") + spec.title;
        // A dialog opens inside the room, clear of the rows under it.
        const int room_rows = std::max(5, height - 2 - rows_below(height));
        const int cols = std::min(spec.width, width - 2), rows = std::min(spec.height, room_rows);
        ImVec2 size(cols, rows), pos((width - cols - 1) / 2, 2 + (room_rows - rows) / 2);
        place_pane(w.layout, pos, size, false, name.c_str());
        ImGui::SetNextWindowSizeConstraints(ImVec2(30, 6), ImVec2(width - 2, room_rows));
        if (w.focus) {
            ImGui::SetNextWindowFocus();
            ImGui::SetNextWindowCollapsed(false);
        }
        bool expanded = begin_pane(
            name.c_str(), ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse, &w.open);
        pane_frame(spec.title, expanded, true);
        if (expanded) {
            const auto origin = ImGui::GetWindowPos(), bounds = ImGui::GetWindowSize();
            ImGui::SetCursorPos(ImVec2(3, 2));
            DialogFooter footer;
            // Leave a blank row on each side of the navigation strip.
            const int footer_rows = std::min(w.footer_rows, std::max(1, (int(bounds.y) - 6) / 3));
            const int bottom = 2 + 2 * footer_rows;
            const float inner_width = std::max(1.f, bounds.x - 7);
            ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(1, 0));
            if (ImGui::BeginChild(
                    "##body", ImVec2(inner_width, std::max(1.f, bounds.y - 2 - bottom)), false,
                    ImGuiWindowFlags_NoBackground | ImGuiWindowFlags_AlwaysUseWindowPadding)) {
                ImGui::Indent(1);
                ImGui::PushTextWrapPos(inner_width - 2);
                pane_body(v, footer);
                ImGui::PopTextWrapPos();
                ImGui::Unindent(1);
            }
            ImGui::EndChild();
            ImGui::PopStyleVar();
            const float y = origin.y + bounds.y - 3;
            const float x = origin.x + 2;
            const float help_x = origin.x + bounds.x - 8;
            w.footer_rows = footer.draw(x, y, help_x - x - 1, footer_rows);
            ImGui::SetCursorScreenPos(ImVec2(help_x, y));
            if (ImGui::Button("?")) {
                help_topic = v;
                present(Help);
            }
            if (ImGui::IsItemHovered())
                ImGui::SetTooltip("Help for %s", spec.title);
        }
        w.focus = false;
        ImGui::End();
    }
}
} // namespace sb

using namespace sb;

extern "C" void board_action(const char *group, const char *label) {
    actions.emplace_back(group, label);
}
extern "C" void board_field(const char *label, int kind) {
    actions.back().fields.emplace_back(label, kind);
}
extern "C" void board_shelf(const char *name) { shelf_names.push_back(name); }
extern "C" void board_frame_card(int index, int shelf, const char *about, const char *usual, const char *shown, int flags) {
    if (index < 0 || index >= static_cast<int>(actions.size())) return;
    auto &a = actions[index];
    a.shelf = shelf;
    a.about = about;
    a.usual = usual;
    a.shown = shown;
    a.reads = (flags & 1) != 0;
    a.job = (flags & 2) != 0;
    // What Find looks through, in lower case.
    a.words = a.label + " " + a.group + " " + a.shown + " " + a.about;
    if (shelf >= 0 && shelf < static_cast<int>(shelf_names.size())) a.words += " " + shelf_names[shelf];
    for (const auto &f : a.fields) a.words += " " + f.label;
    a.words = lower(a.words);
}
extern "C" void board_extension_shortcut(int key) {
    const auto &g = *ImGui::GetCurrentContext();
    if (frames_keyboard() && !g.OpenPopupStack.Size) { frames_shortcut = key; return; }
    if (busy || !g.NavWindow || g.OpenPopupStack.Size) return;
    if (desk[Trunk].open && g.NavWindow->RootWindow == ImGui::FindWindowByName(" Bring this Line onto a Trunk")) { trunk_shortcut = key; return; }
    if (desk[WorkspaceSettings].open && g.NavWindow->RootWindow == ImGui::FindWindowByName(" Extension settings")) {
        settings_shortcut = key;
        return;
    }
    auto *window = ImGui::FindWindowByName(" Add Extension");
    if (desk[AddAgent].open && g.NavWindow->RootWindow == window) {
        advance_extension = (key == 9 && (extension_page == ExtensionPage::Assistant || extension_page == ExtensionPage::Workspace || extension_page == ExtensionPage::WorktreeReady)) ||
                            (key == 10 && extension_page == ExtensionPage::Review);
        return;
    }
    // Any other dialog: the form in it takes the key when it is drawn next.
    for (int i = 0; i < ViewCount; ++i)
        if (desk[i].open && g.NavWindow->RootWindow == ImGui::FindWindowByName((std::string(" ") + windows[i].title).c_str())) {
            shortcut_view = static_cast<View>(i);
            shortcut_key = key;
            return;
        }
}
extern "C" int board_extension_task() { return extension_task; }
extern "C" int board_take_action() {
    int index = submitted;
    submitted = -1;
    return index;
}
extern "C" int board_take_cancel() {
    int c = cancel_requested ? 1 : 0;
    cancel_requested = false;
    return c;
}
extern "C" void board_clear_secrets(int index) {
    if (index < 0 || index >= static_cast<int>(actions.size()))
        return;
    for (auto &f : actions[index].fields)
        if (f.secret)
            f.value.fill(0);
}
extern "C" const char *board_value(int i) {
    const auto &f = actions[last_action].fields.at(i);
    return f.checkbox ? (f.checked ? "1" : "") : f.value.data();
}
extern "C" void board_result(const char *text, int state) {
    auto &w = desk[result_owner];
    w.result = text;
    w.result_state = state;
    busy = state == 1;
    const bool was_watched = w.watched;
    if (busy) {
        w.watched = w.watched || w.open;
    } else {
        w.unseen = w.watched && !w.open && *text;
        w.watched = false;
    }
    if (result_owner == Note && state == 0 && w.action >= 0) {
        // A note that was added is not left in the field to be added again.
        for (auto &field : actions[w.action].fields)
            if (field.label == "Message") field.value.fill(0);
    }
    // Status says whether the PBX keeps a prepared plan. Resuming it,
    // cancelling it or connecting ends it. Anything else, the local archive
    // or a review, leaves what Status said.
    if (result_owner == Trunk && !busy && state == 0) {
        if (extension_task == EXT_INSPECT) trunk_pending = w.result.find("\nPending plan ") != std::string::npos;
        else if (extension_task == TRUNK_RESUME || extension_task == TRUNK_CANCEL || extension_task == EXT_APPLY) trunk_pending = false;
    }
    if ((result_owner == WorkspaceSettings || result_owner == Trunk) && !busy) w.reviewing = state == 0 && extension_task == EXT_REVIEW;
    if (result_owner == AddAgent && !busy) {
        if (extension_task == EXT_NEXT) {
            extension_page = state == 0 ? ExtensionPage::Workspace : ExtensionPage::Assistant;
            focus_extension_name = state != 0;
        }
        if (extension_task == EXT_REVIEW || extension_task == EXT_APPLY) {
            extension_page = created_worktree ? ExtensionPage::WorktreeReady : ExtensionPage::Workspace;
            if (state == 0 && extension_task == EXT_REVIEW) extension_page = ExtensionPage::Review;
            if (state == 0 && extension_task == EXT_APPLY) {
                auto &workspace = actions[w.action].fields[EXT_WORKSPACE].value;
                if (std::string(workspace.data()) == "New worktree") {
                    std::snprintf(workspace.data(), workspace.size(), "Another folder");
                    created_worktree = true;
                    extension_page = ExtensionPage::WorktreeReady;
                    w.result.clear();
                    // The review that follows is one more task of the same
                    // work: a dialog that was closed over the first is told
                    // of the second, not of the worktree in between.
                    w.unseen = false;
                    w.watched = was_watched;
                    extension_submit(EXT_REVIEW);
                } else extension_page = ExtensionPage::Installed;
            }
        }
    }
}
extern "C" void board_lines(const char *lines, const char *relays, const char *client, const char *labels, const char *extensions, const char *pbx, const char *launchable) {
    attached_dir = client;
    auto split = [](const char *text, std::vector<std::string> &out) {
        out.clear();
        std::istringstream input(text);
        for (std::string line; std::getline(input, line);)
            if (!line.empty())
                out.push_back(line);
    };
    split(lines, known_lines);
    split(pbx, pbx_lines);
    split(launchable, launchable_extensions);
    split(relays, relay_lines);
    split(labels, relay_labels);
    split(extensions, known_extensions);
}
extern "C" void board_extra(int i, const char *text, const char *inks) {
    extra_text[i] = text;
    extra_inks[i] = inks;
}
extern "C" void board_toggle_view(int i) {
    if (i < 0 || i >= ViewCount)
        return;
    if (i == Roadmaps) {
        enter_room(room == RoomRoadmaps ? RoomBoard : RoomRoadmaps);
        return;
    }
    if (i == Frames) {
        enter_room(room == RoomFrames ? RoomBoard : RoomFrames);
        return;
    }
    if (i == AddAgent && !desk[i].open) {
        // A job that the dialog holds is shown as it was left.
        launch_form(AddAgent, windows[AddAgent].title);
        return;
    }
    if (desk[i].open)
        desk[i].open = false;
    else
        present(static_cast<View>(i));
}
extern "C" int board_views() {
    // The width is for the drawn rows an older PBX sends in place of data.
    // The assistants of a pair are read while their room is on screen.
    return (desk[Broadcasts].open || (room == RoomBoard && status_shown == StatusBroadcasts) ? 1 : 0) | (roadmaps_wanted() ? 2 : 0) | (desk[Relays].open || (room == RoomBoard && status_shown == StatusHealth) ? 4 : 0) |
           (desk[WorkstationBays].open ? 8 : 0) | (room == RoomPair ? 16 : 0) | (100 << 8);
}
extern "C" void board_help() {
    // In a dialog F1 explains the dialog, wherever the pointer rests.
    const View dialog = focused_dialog();
    if (dialog != ViewCount) {
        help_topic = dialog;
        present(Help);
        return;
    }
    // On the book itself F1 closes it. Anywhere else it opens the book on
    // the room on screen, and at the word of the thing under the pointer
    // where the hint line names one.
    if (phrase_has_keys()) {
        help_close();
        return;
    }
    help_topic = room_topic();
    present(Help);
    phrase_point(pointed_term());
}
extern "C" int board_dismiss() {
    auto &g = *ImGui::GetCurrentContext();
    if (g.OpenPopupStack.Size || g.ActiveId)
        return false;
    for (int i = 0; g.NavWindow && i < ViewCount; ++i)
        if (desk[i].open && g.NavWindow->RootWindow ==
                                ImGui::FindWindowByName((std::string(" ") + windows[i].title).c_str())) {
            if (busy && static_cast<View>(i) == result_owner) {
                cancel_requested = true;
                return true;
            }
            desk[i].open = false;
            return true;
        }
    // An open phrase book closes before Esc leads anywhere.
    if (help_open()) {
        help_close();
        return true;
    }
    // In the Frame room Esc leads from the form to the list first.
    if (room == RoomFrames && frames_escape()) return true;
    // With no dialog to close, Esc leads back to the Board.
    if (room != RoomBoard) {
        enter_room(RoomBoard);
        return true;
    }
    return false;
}
extern "C" int board_editing() {
    // Whether the next key belongs to a text field: one holds the keyboard
    // now, or was asked to take it in the frame to come. The toolkit's own
    // report runs a frame late both ways: it misses a field that has just
    // taken the keyboard and still names one that has just given it up.
    const auto &g = *ImGui::GetCurrentContext();
    return (g.ActiveId != 0 && g.ActiveId == g.InputTextState.ID) || g.FocusRequestNextWindow != nullptr;
}
// Esc in a text field leaves the field and keeps what was typed. The toolkit
// alone would put back the text the field held before.
extern "C" void board_leave_field() { ImGui::ClearActiveID(); }
extern "C" void board_key(int code, unsigned int rune) {
    auto &io = ImGui::GetIO();
    if (rune)
        io.AddInputCharacter(rune);
    if (code > 0 && code < 512) {
        io.KeysDown[code] = true;
        io.KeysDownDuration[code] = -1;
    }
}
extern "C" void board_init(const char *unicode_sample, uint32_t foreground[256], uint32_t background[256]) {
    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGui::GetIO().IniFilename = nullptr;
    auto &io = ImGui::GetIO();
    io.KeyMap[ImGuiKey_Backspace] = 8;
    io.KeyMap[ImGuiKey_Enter] = 13;
    io.KeyMap[ImGuiKey_Escape] = 27;
    io.KeyMap[ImGuiKey_LeftArrow] = 256;
    io.KeyMap[ImGuiKey_RightArrow] = 257;
    io.KeyMap[ImGuiKey_Home] = 258;
    io.KeyMap[ImGuiKey_End] = 259;
    io.KeyMap[ImGuiKey_Delete] = 260;
    io.KeyMap[ImGuiKey_Tab] = 9;
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
    // A window moves only when its title row is dragged. A press anywhere
    // else in it is left to what lies under the pointer.
    io.ConfigWindowsMoveFromTitleBarOnly = true;
    io.KeyMap[ImGuiKey_Space] = 32;
    io.KeyMap[ImGuiKey_UpArrow] = 261;
    io.KeyMap[ImGuiKey_DownArrow] = 262;
    io.KeyMap[ImGuiKey_PageUp] = 263;
    io.KeyMap[ImGuiKey_PageDown] = 264;
    actions.clear();
    frames_reset();
    for (auto &w : desk)
        w = WindowState{};
    submitted = last_action = -1;
    busy = false;
    cancel_requested = false;
    ImTui_ImplText_Init();
    auto &style = ImGui::GetStyle();
    style.WindowMinSize = ImVec2(18, 5);
    style.FramePadding = ImVec2(1, 0);
    style.WindowPadding = ImVec2(3, 1);
    style.ItemSpacing = ImVec2(1, 0);
    style.WindowBorderSize = 0;
    style.Colors[ImGuiCol_WindowBg] = ImVec4(0.04f, 0.06f, 0.09f, 1.0f);
    style.Colors[ImGuiCol_Border] = fore_blue;
    style.Colors[ImGuiCol_TextDisabled] = fore_blue;
    style.Colors[ImGuiCol_TitleBg] = style.Colors[ImGuiCol_WindowBg];
    style.Colors[ImGuiCol_TitleBgActive] = style.Colors[ImGuiCol_WindowBg];
    style.Colors[ImGuiCol_TitleBgCollapsed] = style.Colors[ImGuiCol_WindowBg];
    style.Colors[ImGuiCol_MenuBarBg] = back_bar;
    style.Colors[ImGuiCol_Header] = back_select;
    style.Colors[ImGuiCol_HeaderHovered] = back_hover;
    style.Colors[ImGuiCol_HeaderActive] = back_hover;
    // A field and a list sit on a ground of their own between "[" and "]".
    // A button is its label between the same ends, lit under the pointer.
    style.Colors[ImGuiCol_FrameBg] = back_field;
    style.Colors[ImGuiCol_FrameBgHovered] = back_field_hover;
    style.Colors[ImGuiCol_FrameBgActive] = back_select;
    style.Colors[ImGuiCol_Button] = ImVec4(0, 0, 0, 0);
    style.Colors[ImGuiCol_ButtonHovered] = back_hover;
    style.Colors[ImGuiCol_PopupBg] = back_popup;
    style.Colors[ImGuiCol_NavHighlight] = fore_yellow;
    style.Colors[ImGuiCol_CheckMark] = fore_green;
    style.Colors[ImGuiCol_ScrollbarBg] = fore_faint;
    style.Colors[ImGuiCol_ScrollbarGrab] = fore_muted;
    style.Colors[ImGuiCol_ScrollbarGrabHovered] = fore_blue;
    style.Colors[ImGuiCol_ScrollbarGrabActive] = fore_bright;
    style.ScrollbarSize = 1;
    // ImTUI stores an ANSI cube index per foreground. Recover these distinct
    // theme inks at the tcell boundary so a truecolor terminal gets exact RGB.
    const auto cell = [](ImU32 ink) {
        const unsigned r = (ink >> IM_COL32_R_SHIFT) & 255;
        const unsigned g = (ink >> IM_COL32_G_SHIFT) & 255;
        const unsigned b = (ink >> IM_COL32_B_SHIFT) & 255;
        const auto cube = [](unsigned c) { return (c * 5 + 127) / 255; };
        return 16 + 36 * cube(r) + 6 * cube(g) + cube(b);
    };
    for (ImU32 ink :
         {ImU32(fore_blue), ImU32(fore_red), ImU32(fore_yellow), ImU32(fore_green), ImU32(fore_muted), ImU32(fore_violet),
          ImU32(fore_bright), ImU32(minimizer_idle), ImU32(minimizer_hover), ImGui::GetColorU32(ImGuiCol_ButtonActive)}) {
        const unsigned r = (ink >> IM_COL32_R_SHIFT) & 255;
        const unsigned g = (ink >> IM_COL32_G_SHIFT) & 255;
        const unsigned b = (ink >> IM_COL32_B_SHIFT) & 255;
        foreground[cell(ink)] = (r << 16) | (g << 8) | b;
    }
    // A background is a cube cell as well, and the cube has no dark blues.
    // Each key below stands for the colour beside it.
    background[cell(back_bar)] = 0x1a2430;
    background[cell(back_select)] = 0x20344d;
    background[cell(back_hover)] = 0x2b4a6e;
    background[cell(back_field)] = 0x121c2b;
    background[cell(back_field_hover)] = 0x18263a;
    background[cell(back_popup)] = 0x0f1722;
    foreground[cell(fore_faint)] = 0x46546a;
    screen.reset(new ImTui::TScreen());
    reset_layout = true;
    selected_call = 0;
    wide_sample = unicode_sample;
    live = false;
    transcript_width = 0;
    follow = true;
    transcript_changed = false;
    status_shown = StatusOverview;
}

extern "C" void board_snapshot(const char *line, const char *error, const char *id,
                                const char *text, const char *overview, const char *topology, const char *text_inks, const char *overview_inks, const char *topology_inks) {
    live = true;
    if (transcript_id != id || live_transcript != text || transcript_inks != text_inks) {
        transcript_changed = true;
        transcript_width = 0;
        live_transcript = text;
        transcript_inks = text_inks;
    }
    if (live_line != line && desk[Compose].action >= 0) {
        auto &composer = desk[Compose];
        // A reviewed draft belongs to the Line that was on screen. It does
        // not follow to another Line, and the hint line says that it went.
        if (composer.reviewing)
            announce("Dropped — a broadcast that was reviewed for the Line " + live_line + " and not sent. A draft does not follow to another Line; compose it again here.");
        for (auto &field : actions[composer.action].fields) {
            field.value.fill(0);
            field.touched = false;
        }
        composer.reviewing = false;
        // A result that was not read yet stays to be read.
        if (!composer.unseen) {
            composer.action = -1;
            composer.result.clear();
        }
    }
    live_line = line;
    live_error = error;
    transcript_id = id;
    live_overview = overview;
    live_topology = topology;
    overview_colors = overview_inks;
    topology_colors = topology_inks;
    live_calls.clear();
}

extern "C" void board_add_call(const char *id, const char *subject, const char *status, const char *floor, const char *participants, const char *route, const char *progress, long long last, int turns) {
    live_calls.push_back({id, subject, status, floor, participants, route, progress, last, turns});
}

extern "C" int board_selected() { return selected_call; }
extern "C" void board_select(int index) { selected_call = index; }

extern "C" void board_close() {
    screen.reset();
    ImTui_ImplText_Shutdown();
    ImGui::DestroyContext();
}

// The Board: the calls on the Line, the selected conversation with the dock
// under it, and the Line's status.
static void draw_board_room(int width, float pane_height, bool toggle_calls, bool toggle_chat, float wheel) {
    const float left = std::min(36, std::max(18, width / 3));
    // Line status stands at the right once the Transcript keeps 56 columns
    // beside it; on a narrower terminal it stands under Calls.
    const bool status_right = live && width >= 132;
    const bool status_below = live && !status_right && pane_height >= 14;
    const float status_width = status_right ? 38 : left;
    // Whole rows: a pane of nine and a half rows is drawn with nine, and one
    // that is not as large as it was asked to be counts as moved by hand and
    // is not fitted to a resized terminal again.
    const float calls_height = status_below ? std::max(7.0f, std::floor(pane_height / 2)) : pane_height;
    place_pane(calls_layout, ImVec2(0, 2), ImVec2(left, calls_height), toggle_calls, " Calls");
    const bool calls_expanded = begin_pane(" Calls", under_book());
    pane_frame("Calls", calls_expanded);
    if (calls_expanded) {
        clip_pane_content();
        ImGui::Indent(4);
        const int count = live ? static_cast<int>(live_calls.size()) : 3;
        if (live)
            ImGui::TextDisabled("%d conversation%s", count, count == 1 ? "" : "s");
        else
            ImGui::TextDisabled("3 sample calls");
        divider();
        if (live && !count && live_error.empty()) {
            ImGui::TextWrapped("No calls on this line.");
            if (ImGui::Button("Add Extension"))
                launch_form(AddAgent, "Add Extension");
            if (ImGui::Button("Create a Line"))
                present(CreateLine);
        }
        for (int i = 0; i < count; ++i) {
            const LiveCall sample = live ? LiveCall{} : LiveCall{
                std::to_string(i), calls[i], "Sample", "",
                std::string(transcript[i][0]) + " ⇄ " + transcript[i][2], "Demo", "", 0, 0};
            const auto &call = live ? live_calls[i] : sample;
            ImGui::PushID(call.id.c_str());
            if (ImGui::Selectable("##call", selected_call == i, 0, ImVec2(0, 4)))
                selected_call = i;
            if (ImGui::IsItemVisible()) {
                const auto origin = ImGui::GetItemRectMin();
                const auto end = ImGui::GetItemRectMax();
                auto *draw = ImGui::GetWindowDrawList();
                draw->PushClipRect(origin, end, true);
                const std::string label = (selected_call == i ? "› " : "☏ ") + call.subject;
                draw->AddText(origin, ImGui::GetColorU32(i == selected_call ? static_cast<ImVec4>(fore_yellow) : ImGui::GetStyleColorVec4(ImGuiCol_Text)), label.c_str());
                const ImU32 guide = ImGui::GetColorU32(static_cast<ImVec4>(fore_blue));
                for (int row = 1; row <= 3; ++row)
                    draw->AddText(ImVec2(origin.x, origin.y + row), guide, "│");
                draw->AddText(ImVec2(origin.x + 2, origin.y + 1), ImGui::GetColorU32(static_cast<ImVec4>(fore_blue)), call.participants.c_str());
                const auto state = call_state(call);
                draw->AddText(ImVec2(origin.x + 2, origin.y + 2), ImGui::GetColorU32(state_color(call)), state.c_str());
                draw->AddText(ImVec2(origin.x + 2, origin.y + 3), ImGui::GetColorU32(static_cast<ImVec4>(fore_blue)), call.route.c_str());
                draw->PopClipRect();
            }
            ImGui::PopID();
        }
        ImGui::PopClipRect();
    }
    ImGui::End();

    // The dock sits under the Transcript. Folded, it is its title row.
    const float transcript_width = std::max(18.0f, width - left - 1 - (status_right ? status_width : 0));
    const float dock_rows = live ? dock_height(static_cast<int>(pane_height)) : 0;
    const float dock_taken = dock_rows ? (dock_open ? dock_rows : 1) : 0;
    place_pane(transcript_layout, ImVec2(left, 2), ImVec2(transcript_width, pane_height - dock_taken),
               toggle_chat, " Transcript");
    const bool transcript_expanded = begin_pane(" Transcript", ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse | under_book());
    pane_frame("Transcript", transcript_expanded);
    if (transcript_expanded) {
        clip_pane_content();
        ImGui::Indent(4);
        if (live) {
            if (!live_error.empty())
                ImGui::TextColored(fore_red, "%s", live_error.c_str());
            if (selected_call >= 0 && selected_call < static_cast<int>(live_calls.size())) {
                const auto &call = live_calls[selected_call];
                ImGui::TextColored(fore_yellow, "%s", call.subject.c_str());
                ImGui::TextColored(fore_blue, "%s", call.participants.c_str());
                ImGui::TextColored(state_color(call), "%s · %s", call.route.c_str(), call_state(call).c_str());
                // Korre Audio Queue's SHF switch: a separate lamp beside a fixed button.
                const auto lamp_pos = ImGui::GetCursorScreenPos();
                ImGui::Dummy(ImVec2(1, ImGui::GetTextLineHeight()));
                ImGui::SameLine(0, 0);
                // The switch keeps its bare label on a ground of its own.
                ImGui::PushStyleColor(ImGuiCol_Button, static_cast<ImVec4>(ImColor(80, 80, 80)));
                ImGui::PushStyleColor(ImGuiCol_ButtonHovered, static_cast<ImVec4>(ImColor(120, 120, 120)));
                ImGui::PushStyleColor(ImGuiCol_ButtonActive, static_cast<ImVec4>(ImColor(71, 167, 169)));
                const bool follow_pressed = ImGui::ButtonEx(" Follow ", ImVec2(0, 0), ImGuiButtonFlags_YipPlain);
                ImGui::PopStyleColor(3);
                if (follow_pressed) {
                    follow = !follow;
                    transcript_changed = true;
                }
                if (ImGui::IsItemHovered())
                    hint("Follow — keeps the newest entry in view. Scrolling up pauses it; the lamp turns red.");
                // The way from a conversation to the road of the one who
                // owes the next turn, or of either side.
                const std::string between = " ⇄ ";
                const size_t split = call.participants.find(between);
                std::string traveller;
                for (const std::string &name :
                     {call.floor, call.participants.substr(0, split),
                      split == std::string::npos ? std::string() : call.participants.substr(split + between.size())})
                    if (traveller.empty() && !name.empty() && has_roadmap(name)) traveller = name;
                if (!traveller.empty()) {
                    ImGui::SameLine(0, 2);
                    if (ImGui::Button(("Roadmap of " + traveller).c_str())) open_roadmap(traveller);
                    if (ImGui::IsItemHovered())
                        hint("Roadmap — the arc this Extension posted. Esc or F2 brings you back to this conversation.");
                }
                divider();
                if (begin_conversation()) {
                    if (call.id != transcript_id)
                        ImGui::TextDisabled("Loading transcript...");
                    else if (live_transcript.empty())
                        ImGui::TextDisabled("No entries");
                    else
                        draw_transcript();
                    if (call.id == transcript_id) {
                        // ImGui applies wheel/scrollbar input when the child begins. Only
                        // user scrolling here changes Follow; a refresh may also move ScrollMax.
                        auto *body = ImGui::GetCurrentWindow();
                        const auto &g = *ImGui::GetCurrentContext();
                        const bool wheeling = wheel != 0 && g.WheelingWindow == body;
                        const bool dragging = g.ActiveId == ImGui::GetWindowScrollbarID(body, ImGuiAxis_Y);
                        if (wheeling || dragging) {
                            const bool at_bottom = ImGui::GetScrollY() >= ImGui::GetScrollMaxY() - 0.5f;
                            follow = at_bottom && !(wheeling && wheel > 0);
                        }
                        if (follow && transcript_changed)
                            ImGui::SetScrollHereY(1.0f);
                        transcript_changed = false;
                    }
                }
                ImGui::EndChild();
                // Paint after input so the lamp reflects the scroll position in this frame.
                ImGui::GetWindowDrawList()->AddText(lamp_pos, follow ? fore_green : fore_red, "█");
            } else {
                ImGui::TextDisabled("No conversation selected");
            }
        } else {
            ImGui::TextColored(fore_yellow, "%s", calls[selected_call]);
            divider();
            if (begin_conversation()) {
                for (int i = 0; i < 4; ++i) {
                    const char *line = transcript[selected_call][i];
                    if (i % 2 == 0) {
                        if (i != 0)
                            ImGui::Spacing();
                        ImGui::TextColored(i == 0 ? fore_blue : fore_green, "%s", line);
                    } else {
                        ImGui::TextUnformatted(line ? line : wide_sample.c_str());
                    }
                }
            }
            ImGui::EndChild();
        }
        ImGui::PopClipRect();
    }
    ImGui::End();
    if (status_right || status_below) {
        const ImVec2 status_pos = status_right ? ImVec2(width - status_width - 1, 2)
                                               : ImVec2(0, 2 + calls_height);
        const ImVec2 status_size(status_width, status_right ? pane_height : pane_height - calls_height);
        place_pane(status_layout, status_pos, status_size, false, " Line status");
        const bool expanded = begin_pane(" Line status", under_book());
        pane_frame("Line status", expanded);
        if (expanded) {
            clip_pane_content();
            ImGui::Indent(4);
            ImGui::TextColored(fore_blue, "%s", live_line.c_str());
            if (!live_error.empty())
                ImGui::TextColored(fore_red, "%s", live_error.c_str());
            static const char *const shown_names[] = {"Overview", "Topology", "Health", "Broadcasts"};
            if (ImGui::BeginCombo("##status", shown_names[status_shown])) {
                for (int i = StatusOverview; i <= StatusBroadcasts; ++i) {
                    if (i == StatusTopology && live_topology.empty()) continue;
                    if (ImGui::Selectable(shown_names[i], status_shown == i)) status_shown = i;
                }
                ImGui::EndCombo();
            }
            if (ImGui::IsItemHovered())
                hint("Line status — the Line's overview; its topology, who is attached where; its health: this workstation's PBX, "
                     "the relay of an attached Line and the checkpoint verified last; or its broadcasts with their replies.");
            divider();
            if (status_shown == StatusTopology && !live_topology.empty()) status_lines(live_topology, topology_colors);
            else if (status_shown == StatusHealth) {
                if (extra_text[Relays].empty()) ImGui::TextDisabled("Reading the Line's health...");
                else status_lines(extra_text[Relays], extra_inks[Relays], true);
            } else if (status_shown == StatusBroadcasts) {
                if (extra_text[Broadcasts].empty()) ImGui::TextDisabled("No broadcasts");
                else status_lines(extra_text[Broadcasts], extra_inks[Broadcasts], true);
            } else status_lines(live_overview, overview_colors, pbx_label(live_line));
            ImGui::PopClipRect();
        }
        ImGui::End();
    }
    if (dock_rows)
        draw_dock(ImVec2(left, 2 + pane_height - dock_taken), ImVec2(transcript_width, dock_rows));
}

extern "C" int board_frame(int width, int height, float seconds, int mouse_x, int mouse_y,
                            int mouse_down, float wheel, int toggle_calls, int toggle_chat,
                            const uint32_t **colors, const uint32_t **glyphs) {
    if (width * height > screen->nmax) {
        // The fork's resize frees the color plane only.
        delete[] screen->str_data;
        screen->str_data = nullptr;
    }

    auto &io = ImGui::GetIO();
    io.DisplaySize = ImVec2(width, height);
    io.DeltaTime = seconds;
    io.MousePos = ImVec2(mouse_x + 0.5f, mouse_y + 0.5f);
    io.MouseDown[0] = mouse_down != 0;
    io.MouseWheel = wheel;
    ImGui::NewFrame();
    // What waits in the strip under the room is read once, before the room
    // is given its rows.
    jobs_refresh();
    // A room that is no longer there, the Pair room on a Line that is no
    // pair's, gives way to the Board.
    if (!room_built(room)) enter_room(RoomBoard);

    bool quit = false;
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(1, 0));
    ImGui::PushStyleVar(ImGuiStyleVar_WindowBorderSize, 0.0f);
    if (ImGui::BeginMainMenuBar()) {
        // Menus are named after the thing you act on. An entry that ends in
        // an ellipsis opens a form. The last entry of a menu leads to the
        // Frame room, to every single command for that thing.
        ImGui::PushStyleColor(ImGuiCol_Text, static_cast<ImVec4>(fore_yellow));
        const bool app_menu = ImGui::BeginMenu("☏ Yip");
        ImGui::PopStyleColor();
        if (app_menu) {
            ImGui::PushStyleColor(ImGuiCol_Text, static_cast<ImVec4>(fore_red));
            quit = ImGui::MenuItem("Quit", "q");
            ImGui::PopStyleColor();
            ImGui::EndMenu();
        }
        // The rooms hold what the earlier windows did: the Exchange the Lines
        // and Extensions with their cards, the Team room the relay and its
        // cards, the Frame room every single command.
        if (live && ImGui::BeginMenu("Line")) {
            if (ImGui::MenuItem("Create a Line…")) present(CreateLine);
            if (ImGui::MenuItem("Lines and Extensions", "F3")) enter_room(RoomExchange);
            advanced_entry(OfLines);
            ImGui::EndMenu();
        }
        if (live && ImGui::BeginMenu("Extension")) {
            if (ImGui::MenuItem("Add Extension…", "F8")) launch_form(AddAgent, windows[AddAgent].title);
            if (ImGui::MenuItem("Lines and Extensions", "F3")) enter_room(RoomExchange);
            advanced_entry(OfExtensions);
            ImGui::EndMenu();
        }
        if (live && ImGui::BeginMenu("Call")) {
            if (ImGui::MenuItem("Note as operator…", "r", false, note_possible())) open_note();
            if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                hint(pbx_label(live_line) ? "Note as operator — needs a project Line. On a PBX Line, a broadcast reaches its Extensions."
                     : note_possible() ? "Note as operator — your own words in the selected call. The floor stays where it is."
                                       : "Note as operator — goes into a call. Select one first; a broadcast takes replies, not notes.");
            if (ImGui::MenuItem("Compose broadcast…", "b")) open_compose();
            if (ImGui::IsItemHovered()) hint("Broadcast — one message to several Extensions at once, outside any call.");
            advanced_entry(OfCalls);
            ImGui::EndMenu();
        }
        if (live && ImGui::BeginMenu("Team")) {
            if (ImGui::MenuItem("Administration", "F5")) enter_room(RoomTeam);
            if (ImGui::MenuItem("Workstation and cards")) {
                enter_room(RoomTeam);
                team_request = "open-desk";
            }
            // The helper of a page that waits runs while the room is off
            // screen, whichever vault it holds open.
            if (team_unlocked && ImGui::MenuItem("Lock admin")) team_request = "@lock";
            else if (!team_unlocked && (team_parked == 1 || team_parked == 2) && ImGui::MenuItem("Lock the Team room")) team_request = "@lock";
            advanced_entry(OfTeam);
            ImGui::EndMenu();
        }
        if (ImGui::BeginMenu("View")) {
            // What is on screen now carries a mark.
            const auto mark = [](bool on, const char *label) { return std::string(on ? "✓ " : "  ") + label; };
            if (ImGui::MenuItem(mark(room == RoomBoard, "Board").c_str(), "F2")) enter_room(RoomBoard);
            if (live && ImGui::MenuItem(mark(room == RoomExchange, "Exchange").c_str(), "F3")) enter_room(RoomExchange);
            if (ImGui::MenuItem(mark(room == RoomRoadmaps, "Roadmaps").c_str(), "F4")) enter_room(RoomRoadmaps);
            if (live && ImGui::MenuItem(mark(room == RoomTeam, "Team").c_str(), "F5")) enter_room(RoomTeam);
            if (live && ImGui::MenuItem(mark(room == RoomFrames, "Frame room").c_str(), "F6")) enter_room(RoomFrames);
            // On the Line of a pair F7 is the key of its room.
            const bool paired = room_built(RoomPair);
            if (paired && ImGui::MenuItem(mark(room == RoomPair, "Pair").c_str(), "F7")) enter_room(RoomPair);
            toggle_calls |= ImGui::MenuItem("  Fold Calls", "1");
            toggle_chat |= ImGui::MenuItem("  Fold Transcript", "2");
            if (live && ImGui::MenuItem(mark(dock_open, "Where everyone is").c_str())) toggle_dock();
            if (!parked_jobs().empty() && ImGui::MenuItem("  Newest job", "F12")) board_jobs();
            reset_layout |= ImGui::MenuItem("  Reset layout");
            ImGui::EndMenu();
        }
        // Help holds the phrase book, which F1 opens anywhere, and the How-To
        // library of recipes.
        if (ImGui::BeginMenu("Help")) {
            if (ImGui::MenuItem("Phrase book", "F1")) board_help();
            if (ImGui::MenuItem("How-To…")) present(HowTo);
            if (ImGui::IsItemHovered()) hint("How-To — recipes for what people ask how to do, with the commands to copy.");
            ImGui::EndMenu();
        }
        header_status(width);
        ImGui::EndMainMenuBar();
    }
    ImGui::PopStyleVar(2);
    room_tabs(width);

    // Rows from the top: menu bar, room tabs, the room. Under the room: the
    // jobs strip while a job waits, a line that explains what the pointer is
    // on, when there is height for it, and the key bar.
    const float pane_height = std::max(5, height - 2 - rows_below(height));
    // An open phrase book stands at the right. On a wide terminal the room
    // and its dialogs keep to the columns left of it.
    const int room_width = width - phrase_book_width(width);
    if (room == RoomRoadmaps) draw_roadmaps_room(room_width, 2, static_cast<int>(pane_height));
    if (room == RoomBoard) draw_board_room(room_width, pane_height, toggle_calls != 0, toggle_chat != 0, wheel);
    if (room == RoomFrames) draw_frame_room(room_width, 2, static_cast<int>(pane_height));
    if (room == RoomExchange) draw_exchange_room(room_width, 2, static_cast<int>(pane_height));
    if (room == RoomTeam) draw_team_room(room_width, 2, static_cast<int>(pane_height));
    if (room == RoomPair) draw_pair_room(room_width, 2, static_cast<int>(pane_height));
    if (live) draw_views(room_width, height);
    draw_phrase_book(width, 2, static_cast<int>(pane_height));
    // A key no form took in this frame is not kept for a later one.
    shortcut_view = ViewCount;
    bottom_rows(width, height);
    frame_popups();
    if (board_take_quit()) quit = true;
    reset_layout = false;

    ImGui::Render();
    ImTui_ImplText_RenderDrawData(ImGui::GetDrawData(), screen.get());
    *colors = screen->data;
    *glyphs = screen->str_data;
    std::fill_n(io.KeysDown,IM_ARRAYSIZE(io.KeysDown),false);
    return quit;
}

extern "C" void board_team_assistant(const char *line, const char *name) {
    if (!*line || !*name) return;
    const std::string label = std::string("PBX · ") + line;
    // A job that the dialog holds for this Extension is shown as it was
    // left. One for another Extension is shown too, and is in the way: the
    // Team room stays, so that its page can ask again.
    bool same = false;
    if (desk[AddAgent].action >= 0 && holds_job(AddAgent)) {
        const auto &held = actions[desk[AddAgent].action].fields;
        same = label == held[EXT_LINE].value.data() && std::string(name) == held[EXT_NAME].value.data();
    }
    if (!launch_form(AddAgent, "Add Extension", !same)) {
        if (same && room == RoomTeam) enter_room(RoomBoard);
        return;
    }
    const int index = desk[AddAgent].action;
    if (index < 0) return;
    auto &fields = actions[index].fields;
    if (std::find(pbx_lines.begin(), pbx_lines.end(), label) == pbx_lines.end())
        pbx_lines.push_back(label);
    std::snprintf(fields[EXT_LINE].value.data(), fields[EXT_LINE].value.size(), "%s", label.c_str());
    std::snprintf(fields[EXT_NAME].value.data(), fields[EXT_NAME].value.size(), "%s", name);
    focus_extension_name = false;
    // The page that handed over does not wait, so its helper stops when the
    // room is left.
    if (room == RoomTeam) enter_room(RoomBoard);
}
// Team administration is on screen while the Team room is. Leaving the room
// stops the helper and so locks what it had unlocked, unless its page waits:
// then it runs on, and the row of jobs says so (team_session.go).
extern "C" int board_team_visible() { return room == RoomTeam; }
extern "C" void board_team_parked(int state) { team_parked = state; }
extern "C" const char *board_team_command() { return team_request.c_str(); }
extern "C" const char *board_team_value(int i) { return i >= 0 && i < int(team_fields.size()) ? team_fields[i].value.data() : nullptr; }
extern "C" void board_team_sent(int waiting) { team_request.clear(); team_waiting = waiting; }
extern "C" void board_team_reset(const char *title, const char *detail, const char *error, const char *copy, int unlocked) {
    team_scrub_fields(); team_fields.clear(); team_buttons.clear();
    team_wipe(team_detail); team_wipe(team_copy);
    team_title = title; team_detail = detail; team_error = error; team_copy = copy;
    team_unlocked = unlocked; team_waiting = false; team_request.clear();
}
extern "C" void board_team_field(const char *label, const char *value, int secret) {
    TeamField f{}; f.label=label; f.secret=secret;
    std::snprintf(f.value.data(), f.value.size(), "%s", value); team_fields.push_back(f);
}
extern "C" void board_team_button(const char *id, const char *label) { team_buttons.emplace_back(id,label); }
