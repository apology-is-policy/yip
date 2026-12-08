// The Frame room: every form of the board on nine shelves, with a search. The
// list is at the left. The chosen form, the command line it would run and its
// result are at the right. On a narrow terminal one of the two is shown.

std::vector<std::string> shelf_names;
std::array<char, 96> frames_find{};
std::set<int> open_shelves;
// The list's cursor: a form by its index, or a shelf's head as -(shelf + 1).
const int no_row = -1000;
int frames_cursor = no_row;
bool frames_focus_find = false, frames_focus_list = false, frames_focus_form = false, frames_reveal = false;
// On a narrow terminal the form stands in place of the list.
bool frames_form_up = false, frames_narrow = false, frames_filtered = false;
int frames_shortcut = 0, frames_drawn = -2;
std::vector<int> frames_keys;
// The command line of the chosen form, read again when a value changes.
struct CommandWord {
    char kind;
    std::string text;
};
std::string command_key, command_copy, frames_needed;
std::vector<CommandWord> command_words;
double copied_until = 0;

void frames_reset() {
    shelf_names.clear();
    frames_find.fill(0);
    open_shelves.clear();
    frames_cursor = no_row;
    frames_focus_find = frames_focus_list = frames_focus_form = frames_reveal = frames_form_up = frames_narrow = frames_filtered = false;
    frames_shortcut = 0;
    frames_drawn = -2;
    frames_keys.clear();
    command_key.clear();
    command_copy.clear();
    frames_needed.clear();
    command_words.clear();
    copied_until = 0;
}

// The shelves, in the order in which frames.go names them.
enum Shelf { ShelfLines, ShelfCalls, ShelfBays, ShelfStation, ShelfJoin, ShelfHost, ShelfKeys, ShelfFiles, ShelfHealth };

const char *const advanced_label = "Advanced ▸";

struct Advanced {
    std::vector<int> shelves;
    const char *gloss;
};
const Advanced advanced[] = {
    {{ShelfLines, ShelfStation, ShelfBays},
     "Advanced — every single command for Lines, this workstation's PBX and its Bays, as a form in the Frame room."},
    {{ShelfLines, ShelfFiles}, "Advanced — every single command for Extensions and for moving files between them, as a form in the Frame room."},
    {{ShelfCalls}, "Advanced — every single command for calls and broadcasts, as a form in the Frame room."},
    {{ShelfJoin, ShelfHost, ShelfKeys}, "Advanced — every single step of joining, hosting and keys by hand, as a form in the Frame room."},
};

// The search is emptied and the form that was chosen stays chosen: only the
// list changes.
void open_advanced(Subject subject) {
    if (!room_built(RoomFrames)) return;
    frames_find.fill(0);
    frames_filtered = false;
    open_shelves.clear();
    for (int shelf : advanced[subject].shelves) open_shelves.insert(shelf);
    frames_cursor = -(advanced[subject].shelves.front() + 1);
    frames_reveal = frames_focus_list = true;
    frames_form_up = false;
    enter_room(RoomFrames);
}

void advanced_button(Subject subject) {
    if (ImGui::Button(advanced_label)) open_advanced(subject);
    if (ImGui::IsItemHovered()) hint(advanced[subject].gloss);
}

void advanced_entry(Subject subject) {
    if (ImGui::MenuItem(advanced_label)) open_advanced(subject);
    if (ImGui::IsItemHovered()) hint(advanced[subject].gloss);
}

std::string lower(std::string text) {
    for (char &c : text)
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    return text;
}

std::string upper(std::string text) {
    for (char &c : text)
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    return text;
}

// Whether a text holds what was typed at the start of one of its words:
// "pair" finds "pairing" and "pair-join", and does not find "repair".
bool holds(const std::string &text, const std::string &typed) {
    for (size_t at = text.find(typed); at != std::string::npos; at = text.find(typed, at + 1))
        if (at == 0 || !std::isalnum(static_cast<unsigned char>(text[at - 1]))) return true;
    return false;
}

// Whether the keyboard is with the room: in one of its panes, and in which.
bool frames_in(const char *pane) {
    const auto &g = *ImGui::GetCurrentContext();
    return g.NavWindow && g.NavWindow->RootWindow == ImGui::FindWindowByName(pane);
}
bool frames_keyboard() {
    const auto &g = *ImGui::GetCurrentContext();
    return room == RoomFrames && (!g.NavWindow || frames_in(" Frame room") || frames_in(" Command"));
}

// Esc in the room: from the form back to the list. The answer says whether
// there was a way back.
bool frames_escape() {
    if (frames_narrow ? frames_form_up : frames_in(" Command")) {
        frames_form_up = false;
        frames_focus_list = true;
        return true;
    }
    return false;
}

// Keys the room takes for itself. The answer says whether it did.
bool frames_key(int code, unsigned int rune) {
    const auto &g = *ImGui::GetCurrentContext();
    if (room != RoomFrames || g.OpenPopupStack.Size) return false;
    const bool list = !g.NavWindow || frames_in(" Frame room");
    // A dialog over the room keeps the keyboard.
    if (!list && !frames_in(" Command")) return false;
    if (rune == '/') {
        frames_keys.push_back('/');
        return true;
    }
    if (list && (code == 13 || (code >= 256 && code <= 259) || (code >= 261 && code <= 264))) {
        frames_keys.push_back(code);
        return true;
    }
    // The Board's letters do nothing behind this room.
    return rune != 0 && code == 0;
}

void choose_frame(int index) {
    if (index < 0 || index >= static_cast<int>(actions.size())) return;
    if (busy && result_owner == Frames) return;
    frames_cursor = index;
    if (desk[Frames].action != index) {
        choose_action(Frames, index);
        frames_needed.clear();
    }
}

void read_command(int index) {
    std::string key;
    std::vector<std::string> held = held_values(index, &key);
    if (key == command_key) return;
    command_key = key;
    frames_needed.clear();
    command_words.clear();
    command_copy.clear();
    std::vector<char *> values;
    for (auto &value : held) values.push_back(const_cast<char *>(value.c_str()));
    char *answer = board_command_line(index, values.empty() ? nullptr : values.data(), static_cast<int>(values.size()));
    if (!answer) return;
    const std::string text = answer;
    std::free(answer);
    const size_t cut = text.find('\x1e');
    if (cut == std::string::npos) return;
    command_copy = text.substr(0, cut);
    for (size_t at = cut + 1; at < text.size();) {
        size_t end = text.find('\x1f', at);
        if (end == std::string::npos) end = text.size();
        if (end > at) command_words.push_back({text[at], text.substr(at + 1, end - at - 1)});
        at = end + 1;
    }
}

// The values the form still needs, as a sentence.
std::string still_needed() {
    std::string names;
    for (const auto &word : command_words)
        if (word.kind == 'm' && word.text.size() > 2) {
            if (!names.empty()) names += ", ";
            names += word.text.substr(1, word.text.size() - 2);
        }
    return names;
}

// "This runs": the command line in a frame of its own, a flag kept with its
// value, with a way to copy it once nothing is missing.
void command_box(int index, float width) {
    read_command(index);
    const int outer = std::max(24, static_cast<int>(width));
    const int inner = outer - 4;
    struct Placed {
        int row, column;
        std::string text;
        ImU32 ink;
    };
    std::vector<Placed> placed;
    int row = 0, column = 0;
    const ImU32 plain = ImGui::GetColorU32(ImGuiCol_Text);
    for (size_t i = 0; i < command_words.size(); ++i) {
        const auto &word = command_words[i];
        if (word.kind == 'n') {
            // A remark stands on lines of its own.
            if (column) ++row, column = 0;
            for (const auto &line : wrap_lines(word.text, inner)) placed.push_back({row++, 0, line, ImU32(fore_muted)});
            continue;
        }
        const bool flag = word.text.rfind("--", 0) == 0;
        int need = cells(word.text);
        if (flag && i + 1 < command_words.size() && command_words[i + 1].text.rfind("--", 0) != 0 && command_words[i + 1].kind != 'n') {
            const int pair = need + 1 + cells(command_words[i + 1].text);
            if (pair <= inner - 4) need = pair;
        }
        if (column && column + 1 + need > inner) {
            ++row;
            column = 4;
        } else if (column) {
            ++column;
        }
        const std::string shown = fit(word.text, inner - column);
        placed.push_back({row, column, shown, word.kind == 'm' ? ImU32(fore_yellow) : flag ? ImU32(fore_blue) : plain});
        column += cells(shown);
    }
    int lines = placed.empty() ? 1 : placed.back().row + 1;
    const bool can_copy = !command_copy.empty();
    const int rows = lines + (can_copy ? 1 : 0);
    const ImVec2 at = ImGui::GetCursorScreenPos();
    const ImVec2 first = text_box("This runs", rows, outer);
    auto *draw = ImGui::GetWindowDrawList();
    for (const auto &word : placed) draw->AddText(ImVec2(first.x + word.column, first.y + word.row), word.ink, word.text.c_str());
    if (can_copy) {
        const bool copied = ImGui::GetTime() < copied_until;
        const std::string label = copied ? "Copied ✓" : "Copy command";
        ImGui::SetCursorScreenPos(ImVec2(at.x + outer - 2 - (cells(label) + 4), at.y + rows));
        if (copied) ImGui::PushStyleColor(ImGuiCol_Text, static_cast<ImVec4>(fore_green));
        if (ImGui::Button((label + "###copy-command").c_str())) {
            copy_text(command_copy);
            copied_until = ImGui::GetTime() + 1.5;
        }
        if (copied) ImGui::PopStyleColor();
        if (ImGui::IsItemHovered()) hint("Copies this command line to your clipboard, to run it in a terminal yourself.");
        ImGui::SetCursorScreenPos(ImVec2(at.x, at.y + rows + 2));
    }
}

void open_job(int index) {
    const std::string &group = actions[index].group;
    if (group == "Add Extension") launch_form(AddAgent, windows[AddAgent].title);
    else if (group == "Extension settings") launch_form(WorkspaceSettings, "Extension settings");
    else if (group == "Bring this Line onto a Trunk") launch_form(Trunk, windows[Trunk].title);
    else present(ManageLines);
}

// The chosen form: what it does, its fields, the command line, the result.
void frame_form(float width, DialogFooter &footer) {
    auto &w = desk[Frames];
    const int shortcut = frames_shortcut;
    frames_shortcut = 0;
    if (w.action < 0) {
        ImGui::TextWrapped("Every form of the board stands here, on nine shelves. Open a shelf at the left, or press / "
                           "and type a word to find a form by its name, its command or what it does.");
        ImGui::Dummy(ImVec2(1, 1));
        ImGui::PushStyleColor(ImGuiCol_Text, static_cast<ImVec4>(fore_muted));
        ImGui::TextWrapped("Each form shows the command line it would run. One that only reads runs at once. Any "
                           "other shows its values once more before it runs.");
        ImGui::PopStyleColor();
        focus_first_field = false;
        return;
    }
    auto &action = actions[w.action];
    const bool running = w.result_state == 1 && result_owner == Frames;
    // Where one pane is shown at a time, the way back is a button too.
    if (frames_narrow && !running) footer.add("‹ Forms", [] { frames_escape(); });
    ImGui::TextWrapped("%s", action.about.c_str());
    if (!action.usual.empty()) {
        ImGui::TextColored(fore_muted, "%s", "Usually done for you by");
        ImGui::SameLine(0, 1);
        ImGui::TextColored(fore_blue, "%s", action.usual.c_str());
    }
    if (action.job) {
        ImGui::Dummy(ImVec2(1, 1));
        command_box(w.action, width);
        const int index = w.action;
        footer.add("Open the job ▸", [index] { open_job(index); }, shortcut != 0);
        focus_first_field = false;
        return;
    }
    // A form in which a dialog holds a job is that dialog's while it does.
    if (held_elsewhere(Frames, w.action, footer, shortcut != 0)) {
        w.reviewing = false;
        focus_first_field = false;
        return;
    }
    const bool summary = w.reviewing || running;
    // A review is for the Line that was on the board when it was made.
    const bool elsewhere = w.reviewing && w.line != live_line;

    ImGui::PushStyleColor(ImGuiCol_Text, static_cast<ImVec4>(fore_muted));
    action_guide(action, false);
    ImGui::PopStyleColor();
    divider();
    if (elsewhere) reviewed_elsewhere(w.line);
    else if (w.reviewing) ImGui::TextColored(fore_yellow, "%s", "Check the values. Apply runs the command below.");
    std::vector<std::string> labels;
    for (const auto &field : action.fields)
        if (!field.checkbox) labels.push_back(field.label);
    if (action.fields.empty()) ImGui::TextColored(fore_muted, "%s", "This command takes no values.");
    begin_form(labels);
    ImGui::PushID(w.action);
    Field *invalid_name = form_fields(Frames, action, summary);
    ImGui::PopID();
    end_form();
    ImGui::Dummy(ImVec2(1, 1));
    if (!running) happen_box(w.action, width, false);
    command_box(w.action, width);
    if (!frames_needed.empty()) ImGui::TextColored(fore_red, "Still needed: %s", frames_needed.c_str());

    const auto run = [&w] {
        if (busy) return;
        submitted = last_action = w.action;
        result_owner = Frames;
        w.reviewing = false;
    };
    // A value that is missing or refused stops the form before it is reviewed.
    const auto ready = [invalid_name] {
        if (invalid_name) {
            invalid_name->touched = true;
            return false;
        }
        frames_needed = still_needed();
        return frames_needed.empty();
    };
    if (busy && result_owner != Frames) {
        ImGui::TextDisabled("Another operation is running");
    } else if (running) {
        footer.add("Cancel", [] { cancel_requested = true; });
    } else if (action.reads) {
        footer.add("Run (F10)", [ready, run] { if (ready()) run(); }, shortcut != 0);
    } else if (w.reviewing) {
        footer.add("Back", [&w] { w.reviewing = false; });
        if (!elsewhere) footer.add("Apply (F10)", run, shortcut == 10);
    } else {
        footer.add("Review (F9)", [&w, ready] {
            if (!ready()) return;
            w.reviewing = true;
            w.line = live_line;
        }, shortcut == 9);
    }

    ImGui::Dummy(ImVec2(1, 1));
    ImGui::TextColored(fore_blue, "%s", "RESULT");
    if (w.result.empty()) {
        w.result_seen.clear();
        ImGui::TextColored(fore_muted, "%s", action.reads ? "nothing has run yet · Run starts it"
                                                           : "nothing has run yet · Review shows the values once more, Apply runs it");
        return;
    }
    if (w.result != w.result_seen) {
        ImGui::SetScrollHereY(0.0f);
        w.result_seen = w.result;
    }
    ImGui::PushStyleColor(ImGuiCol_Text, static_cast<ImVec4>(w.result_state == 2 ? fore_red : w.result_state == 1 ? fore_blue : fore_green));
    std::istringstream output(w.result);
    for (std::string line; std::getline(output, line);) {
        if (line.empty()) ImGui::Dummy(ImVec2(0, 1));
        else ImGui::TextWrapped("%s", line.c_str());
    }
    ImGui::PopStyleColor();
}

// One row of the list: the form's name, and the command it runs at the right.
void frame_row(int index, float width, bool indent) {
    const auto &action = actions[index];
    const bool chosen = desk[Frames].action == index, at_cursor = frames_cursor == index;
    ImGui::PushID(index);
    if (ImGui::Selectable("##form", at_cursor, 0, ImVec2(width, 1))) {
        choose_frame(index);
        frames_form_up = true;
    }
    if (ImGui::IsItemHovered()) hint((action.label + " — " + action.about).c_str());
    if (at_cursor && frames_reveal) ImGui::SetScrollHereY(0.5f);
    if (ImGui::IsItemVisible()) {
        const auto origin = ImGui::GetItemRectMin(), end = ImGui::GetItemRectMax();
        auto *draw = ImGui::GetWindowDrawList();
        draw->PushClipRect(origin, end, true);
        const float left = origin.x + (indent ? 2 : 0);
        const int room_cells = static_cast<int>(end.x - left) - 1;
        draw->AddText(ImVec2(left, origin.y), chosen ? ImU32(fore_yellow) : ImU32(fore_muted), chosen ? "›" : " ");
        const std::string label = fit(action.label, room_cells - 2);
        draw->AddText(ImVec2(left + 2, origin.y), chosen ? ImU32(fore_yellow) : ImGui::GetColorU32(ImGuiCol_Text), label.c_str());
        // The command fills what is left, when that is enough to tell forms apart.
        const int rest = room_cells - 2 - cells(label) - 3;
        if (rest >= 12) {
            const std::string command = fit(action.shown, rest);
            draw->AddText(ImVec2(end.x - 1 - cells(command), origin.y), fore_muted, command.c_str());
        }
        draw->PopClipRect();
    }
    ImGui::PopID();
}

void take_frame_keys(const std::vector<int> &rows, bool filtered) {
    const int n = static_cast<int>(rows.size());
    for (int key : frames_keys) {
        if (key == '/') {
            frames_focus_find = true;
            frames_form_up = false;
            continue;
        }
        if (!n) continue;
        int at = -1;
        for (int i = 0; i < n; ++i)
            if (rows[i] == frames_cursor) at = i;
        const auto move = [&](int to) {
            at = std::max(0, std::min(n - 1, to));
            frames_cursor = rows[at];
            frames_reveal = true;
            if (frames_cursor >= 0) choose_frame(frames_cursor);
        };
        const bool head = frames_cursor < 0 && frames_cursor != no_row;
        const int shelf = head ? -frames_cursor - 1 : frames_cursor >= 0 ? actions[frames_cursor].shelf : -1;
        switch (key) {
        case 261: move(at < 0 ? n - 1 : at - 1); break; // up
        case 262: move(at < 0 ? 0 : at + 1); break;     // down
        case 263: move(at < 0 ? 0 : at - 10); break;    // page up
        case 264: move(at < 0 ? 0 : at + 10); break;    // page down
        case 258: move(0); break;                       // home
        case 259: move(n - 1); break;                   // end
        case 13:                                        // enter
            if (head) {
                if (open_shelves.count(shelf)) open_shelves.erase(shelf);
                else open_shelves.insert(shelf);
            } else if (frames_cursor >= 0) {
                choose_frame(frames_cursor);
                frames_focus_form = frames_form_up = true;
            }
            break;
        case 257: // right
            if (head) open_shelves.insert(shelf);
            else if (frames_cursor >= 0) frames_focus_form = frames_form_up = true;
            break;
        case 256: // left
            if (head) open_shelves.erase(shelf);
            else if (!filtered && shelf >= 0) {
                frames_cursor = -(shelf + 1);
                frames_reveal = true;
            }
            break;
        }
    }
    frames_keys.clear();
}

void draw_frame_room(int width, int top, int height) {
    auto &g = *ImGui::GetCurrentContext();
    auto &w = desk[Frames];
    // The keyboard starts in the list each time the room is entered.
    if (frames_drawn != g.FrameCount - 1) frames_focus_list = true;
    frames_drawn = g.FrameCount;

    std::vector<std::string> needles;
    {
        std::istringstream typed(lower(frames_find.data()));
        for (std::string word; typed >> word;) needles.push_back(word);
    }
    const bool filtered = !needles.empty();
    // When the search is emptied, the chosen form's shelf opens around it.
    if (frames_filtered && !filtered && w.action >= 0) {
        open_shelves.insert(actions[w.action].shelf);
        frames_cursor = w.action;
        frames_reveal = true;
    }
    frames_filtered = filtered;
    const int shelves = static_cast<int>(shelf_names.size());
    std::vector<std::vector<int>> shown(shelves);
    int total = 0;
    for (int i = 0; i < static_cast<int>(actions.size()); ++i) {
        const auto &action = actions[i];
        if (action.shelf < 0 || action.shelf >= shelves) continue;
        bool match = true;
        for (const auto &needle : needles) match = match && holds(action.words, needle);
        if (match) {
            shown[action.shelf].push_back(i);
            ++total;
        }
    }
    // A form found by its name comes before one that only mentions the words:
    // first a name that begins with what was typed, then one that holds it,
    // then one that holds each word. A shelf is as near the top as its best form.
    std::vector<int> order(shelves);
    for (int shelf = 0; shelf < shelves; ++shelf) order[shelf] = shelf;
    if (filtered) {
        std::string typed;
        for (const auto &needle : needles) typed += (typed.empty() ? "" : " ") + needle;
        const auto rank = [&](int index) {
            const std::string name = lower(actions[index].label);
            if (name.rfind(typed, 0) == 0) return 0;
            if (holds(name, typed)) return 1;
            for (const auto &needle : needles)
                if (!holds(name, needle)) return 3;
            return 2;
        };
        std::vector<int> best(shelves, 4);
        for (int shelf = 0; shelf < shelves; ++shelf) {
            auto &forms = shown[shelf];
            std::stable_sort(forms.begin(), forms.end(), [&](int a, int b) { return rank(a) < rank(b); });
            if (!forms.empty()) best[shelf] = rank(forms.front());
        }
        std::stable_sort(order.begin(), order.end(), [&](int a, int b) { return best[a] < best[b]; });
    }

    frames_narrow = width < 96;
    if (frames_narrow && w.action < 0) frames_form_up = false;
    const bool show_list = !frames_narrow || !frames_form_up, show_form = !frames_narrow || frames_form_up;
    const int list_w = frames_narrow ? width - 1 : std::max(40, std::min(62, width * 2 / 5));
    const int form_w = frames_narrow ? width - 1 : width - 1 - list_w;
    std::vector<int> rows;

    if (show_list && begin_room_pane(" Frame room", "Frame room · every command", ImVec2(0, static_cast<float>(top)),
                                     ImVec2(static_cast<float>(list_w), static_cast<float>(height)))) {
        const auto origin = ImGui::GetWindowPos();
        const float inner = list_w - 5.f;
        if (begin_body("##find", ImVec2(origin.x + 4, origin.y + 2), ImVec2(inner, 2))) {
            ImGui::TextColored(fore_muted, "%s", "Find");
            ImGui::SameLine(0, 2);
            const std::string count = std::to_string(total) + " of " + std::to_string(actions.size());
            ImGui::SetNextItemWidth(std::max(10.f, std::min(34.f, inner - 6 - 4 - cells(count))));
            if (frames_focus_find) ImGui::SetKeyboardFocusHere();
            frames_focus_find = false;
            ImGui::PushStyleColor(ImGuiCol_TextDisabled, static_cast<ImVec4>(fore_muted));
            // Coming back to the field selects what it holds, so that typing replaces it.
            const bool entered = ImGui::InputTextWithHint("##find", "a name, a command, a word", frames_find.data(), frames_find.size(),
                                                          ImGuiInputTextFlags_EnterReturnsTrue | ImGuiInputTextFlags_AutoSelectAll);
            ImGui::PopStyleColor();
            if (ImGui::IsItemHovered()) hint("Find — type a word of a form's name, its command or what it does. Press / to come here.");
            // Enter and the down arrow lead from the field into the list.
            const bool down = ImGui::IsItemActive() && ImGui::IsKeyPressed(ImGui::GetIO().KeyMap[ImGuiKey_DownArrow]);
            if (entered || down) {
                ImGui::ClearActiveID();
                frames_focus_list = true;
                frames_cursor = no_row;
                frames_keys.push_back(262);
            }
            ImGui::SameLine(0, 2);
            ImGui::TextColored(total ? static_cast<ImVec4>(fore_muted) : static_cast<ImVec4>(fore_yellow), "%s", count.c_str());
            divider();
        }
        end_body();
        if (begin_body("##list", ImVec2(origin.x + 4, origin.y + 4), ImVec2(inner, std::max(1.f, height - 5.f)))) {
            if (frames_focus_list) ImGui::SetWindowFocus();
            frames_focus_list = false;
            // The room moves its own cursor through the rows; the toolkit's would be a second one.
            ImGui::PushItemFlag(ImGuiItemFlags_NoNav | ImGuiItemFlags_NoNavDefaultFocus, true);
            const float row_width = inner - 3;
            if (!total) {
                ImGui::Dummy(ImVec2(1, 1));
                ImGui::TextColored(fore_muted, "%s", "No form has all of these words.");
            }
            bool first = true;
            for (int shelf : order) {
                if (shown[shelf].empty()) continue;
                if (filtered) {
                    // A found form stands under the name of its shelf.
                    if (!first) ImGui::Dummy(ImVec2(1, 1));
                    ImGui::TextColored(fore_muted, "%s", upper(shelf_names[shelf]).c_str());
                } else {
                    const bool open = open_shelves.count(shelf) != 0;
                    const int id = -(shelf + 1);
                    ImGui::PushID(id);
                    if (ImGui::Selectable("##shelf", frames_cursor == id, 0, ImVec2(row_width, 1))) {
                        if (open) open_shelves.erase(shelf);
                        else open_shelves.insert(shelf);
                        frames_cursor = id;
                    }
                    if (ImGui::IsItemHovered()) hint("Shelf — forms that belong together. Click, or press Enter, to open or close it.");
                    if (frames_cursor == id && frames_reveal) ImGui::SetScrollHereY(0.5f);
                    if (ImGui::IsItemVisible()) {
                        const auto at = ImGui::GetItemRectMin(), end = ImGui::GetItemRectMax();
                        auto *draw = ImGui::GetWindowDrawList();
                        draw->PushClipRect(at, end, true);
                        draw->AddText(at, fore_blue, open ? "▾" : "▸");
                        draw->AddText(ImVec2(at.x + 2, at.y), open ? ImU32(fore_bright) : ImU32(fore_blue), shelf_names[shelf].c_str());
                        const std::string number = std::to_string(shown[shelf].size());
                        draw->AddText(ImVec2(end.x - 1 - cells(number), at.y), fore_muted, number.c_str());
                        draw->PopClipRect();
                    }
                    ImGui::PopID();
                    rows.push_back(id);
                    if (!open) continue;
                }
                first = false;
                for (int index : shown[shelf]) {
                    frame_row(index, row_width, !filtered);
                    rows.push_back(index);
                }
            }
            ImGui::PopItemFlag();
        }
        end_body();
    }
    if (show_list) end_room_pane();
    if (frames_cursor == no_row && !filtered && !rows.empty()) frames_cursor = rows.front();
    take_frame_keys(rows, filtered);
    frames_reveal = false;

    // F9 and F10 are for the form on screen in this frame. With the form
    // hidden behind the list, or its pane folded, the key is dropped: it
    // does not wait for the next form to be shown.
    if (!show_form) {
        frames_shortcut = 0;
        return;
    }
    const char *title = w.action >= 0 ? actions[w.action].label.c_str() : "Command";
    // The pane does not take the keyboard by appearing: it stays in the list.
    if (begin_room_pane(" Command", title, ImVec2(static_cast<float>(frames_narrow ? 0 : list_w), static_cast<float>(top)),
                        ImVec2(static_cast<float>(form_w), static_cast<float>(height)), ImGuiWindowFlags_NoFocusOnAppearing)) {
        const auto origin = ImGui::GetWindowPos();
        const float inner = form_w - 5.f;
        DialogFooter footer;
        if (begin_body("##form", ImVec2(origin.x + 4, origin.y + 2), ImVec2(inner, std::max(1.f, height - 6.f)))) {
            if (frames_focus_form) {
                ImGui::SetWindowFocus();
                focus_first_field = true;
            }
            frames_focus_form = false;
            ImGui::PushTextWrapPos(inner - 2);
            frame_form(inner - 4, footer);
            ImGui::PopTextWrapPos();
        }
        end_body();
        footer.draw(origin.x + 3, origin.y + height - 3, inner - 4, 1);
    }
    end_room_pane();
    frames_focus_form = false;
    frames_shortcut = 0;
}
