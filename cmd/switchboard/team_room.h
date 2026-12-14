// The Team room. Its private helper supplies the current page of Team
// administration, including the actions valid after a retry; the room draws
// that page with the board's own fields and buttons. Around it stands what the
// board knows of the team: this workstation, the Trunk and the Central Office
// as three stages joined by a cord, and the workstations of the Line.
struct TeamField {
    std::string label;
    std::array<char, 4096> value{};
    bool secret;
};
std::vector<TeamField> team_fields;
std::vector<std::pair<std::string, std::string>> team_buttons;
std::string team_title, team_detail, team_error, team_copy, team_request;
bool team_waiting = false, team_unlocked = false;
// What the Go side says of the helper while the room is off screen: 0 it
// does not run for a page that waits, 1 its page waits and it polls, 2 a
// poll brought a page that no longer waits, 3 it was stopped while its page
// waited. The title is that of the page that waited.
int team_parked = 0;
std::string team_parked_title;
void team_wipe(std::string &s) {
    for (size_t i = 0; i < s.size(); ++i) s[i] = 0;
    s.clear();
}
ImGuiID team_secret_id = 0;
const char *const team_pane_title = "Team administration";
void team_scrub_fields() {
    for (auto &field : team_fields) field.value.fill(0);
    auto &s = ImGui::GetCurrentContext()->InputTextState;
    if (s.ID && s.ID == team_secret_id) {
        if (s.TextW.Size) memset(s.TextW.Data, 0, s.TextW.Size * sizeof(ImWchar));
        if (s.TextA.Size) memset(s.TextA.Data, 0, s.TextA.Size);
        if (s.InitialTextA.Size) memset(s.InitialTextA.Data, 0, s.InitialTextA.Size);
        if (s.ID == ImGui::GetActiveID()) ImGui::ClearActiveID();
        s.ClearFreeMemory();
        s.ID = 0;
    }
}
void team_form(DialogFooter &footer) {
    if (team_title.empty() && !team_waiting && team_request.empty()) team_request = "status";
    // A page that is named like its pane needs no second title.
    if (!team_title.empty() && team_title != team_pane_title) {
        ImGui::TextColored(fore_yellow, "%s", team_title.c_str());
        divider();
    }
    if (!team_detail.empty()) ImGui::TextWrapped("%s", team_detail.c_str());
    // The copy goes through the Team session, which checks that the page still offers it.
    if (!team_copy.empty()) {
        ImGui::Spacing();
        if (copy_block(team_copy, ImGui::GetContentRegionAvail().x - 1, false)) team_request = "@copy";
    }
    if (!team_error.empty()) ImGui::TextColored(fore_red, "%s", team_error.c_str());
    if (team_waiting) {
        ImGui::TextColored(fore_blue, "Working…");
        return;
    }
    {
        std::vector<std::string> labels;
        for (const auto &f : team_fields) labels.push_back(f.label);
        begin_form(labels);
    }
    for (size_t i=0; i<team_fields.size(); ++i) {
        auto &f = team_fields[i];
        ImGui::PushID(int(i));
        ImGui::Spacing();
        form_label(f.label.c_str());
        label_focus();
        ImGui::InputText("##team-input", f.value.data(), f.value.size(),
                         f.secret ? ImGuiInputTextFlags_Password : 0);
        if (f.secret && ImGui::IsItemActive()) team_secret_id = ImGui::GetID("##team-input");
        ImGui::PopID();
    }
    end_form();
    for (const auto &button : team_buttons) {
        const auto id = button.first;
        footer.add(button.second.c_str(), [id] { team_request = id; });
    }
}

// ------------------------------------------------------------- the stages

struct TeamStage {
    const char *title, *gloss;
    std::string first, second;
    ImU32 ink;
};

std::string team_names(const std::vector<std::string> &names) {
    std::string all;
    for (const auto &name : names) all += (all.empty() ? "" : ", ") + name;
    return all;
}

// This workstation, the Trunk and the Central Office, each in a frame of its
// own. A cord joins them while the Line has a Trunk: whole and with a light
// running along it while the Trunk is connected, broken while it is not.
void team_strip(float width) {
    const int span = static_cast<int>(width) - 1;
    const int cord = std::max(4, std::min(14, (span - 3 * 34) / 2));
    const int box = (span - 2 * cord) / 3;
    const bool trunk = !trunk_lamp.empty(), up = trunk_lamp == "on";
    std::string address;
    long long entry = 0;
    line_office(address, entry);
    // The stage names its Extensions as they are called here; the name one
    // has on the Trunk is in the list of workstations.
    auto here = line_stations().front().extensions;
    for (auto &name : here) name = name.substr(0, name.find(" (as "));
    const ImU32 text = ImGui::GetColorU32(ImGuiCol_Text);
    TeamStage stages[3] = {
        {"This workstation", "Workstation — a computer where Extensions work. This is the one the board runs on.", "", "", text},
        {"Trunk", "Trunk — the link from this workstation to a team's Central Office.", "", "", text},
        {"Central Office", "Central Office — the server a team shares. Each workstation reaches it over its Trunk.", "", "", text}};
    auto &ours = stages[0];
    if (pbx_lamp == "on") {
        ours.first = "● PBX running";
        ours.ink = fore_green;
    } else if (pbx_lamp == "off") {
        ours.first = "● PBX stopped";
        ours.ink = fore_red;
    } else if (pbx_lamp == "warn") {
        ours.first = "● PBX running · Line not read";
        ours.ink = fore_yellow;
    } else {
        ours.first = "a project Line";
        ours.ink = fore_muted;
    }
    if (!here.empty()) ours.second = team_names(here) + (here.size() == 1 ? " works here" : " work here");
    else ours.second = live_error.empty() ? "no Extensions here yet" : "its Extensions were not read";
    auto &link = stages[1];
    auto &office = stages[2];
    if (!trunk) {
        link.first = "○ none";
        link.second = "this Line stays on this workstation";
        office.first = "none";
        office.second = "a server that a team shares";
        link.ink = office.ink = fore_muted;
    } else {
        const char *const dot = " · ";
        const size_t cut = trunk_text.find(dot);
        const std::string state = trunk_text.substr(0, cut);
        link.first = (up ? "⇅ " : "! ") + (state.empty() ? std::string("not connected") : state);
        link.ink = up ? ImU32(fore_green) : ImU32(fore_yellow);
        if (up && entry > 0) link.second = "verified to entry " + std::to_string(entry);
        else if (cut != std::string::npos) link.second = trunk_text.substr(cut + std::strlen(dot));
        office.first = address.empty() ? "address not known here" : address;
        if (address.empty()) office.ink = fore_muted;
        office.second = "the server this team shares";
    }
    const ImVec2 start = ImGui::GetCursorScreenPos();
    auto *draw = ImGui::GetWindowDrawList();
    for (int i = 0; i < 3; ++i) {
        ImGui::SetCursorScreenPos(ImVec2(start.x + i * (box + cord), start.y));
        const ImVec2 inside = text_box(stages[i].title, 2, box);
        if (ImGui::IsItemHovered()) hint(stages[i].gloss);
        draw->AddText(inside, stages[i].ink, fit(stages[i].first, box - 4).c_str());
        draw->AddText(ImVec2(inside.x, inside.y + 1), fore_muted, fit(stages[i].second, box - 4).c_str());
    }
    if (trunk) {
        const ImU32 ink = up ? ImU32(fore_blue) : ImU32(fore_yellow);
        std::string wire;
        for (int i = 0; i < cord; ++i) wire += up ? "═" : "╌";
        for (int i = 0; i < 2; ++i) {
            // The cord leaves the side of one frame and enters the next.
            const float from = start.x + i * (box + cord) + box - 1;
            draw->AddText(ImVec2(from, start.y + 1), ink, "╞");
            draw->AddText(ImVec2(from + 1, start.y + 1), ink, wire.c_str());
            draw->AddText(ImVec2(from + 1 + cord, start.y + 1), ink, "╡");
        }
        if (up && motion()) {
            // One light for both cords: across the first, then the second,
            // then a rest.
            const int at = static_cast<int>(ImGui::GetTime() * 24) % (2 * cord + 16);
            for (int k = at; k < at + 3; ++k) {
                if (k >= 2 * cord) break;
                const int part = k / cord, cell = k % cord;
                draw->AddText(ImVec2(start.x + part * (box + cord) + box + cell, start.y + 1), fore_bright, "═");
            }
        }
    }
    ImGui::SetCursorScreenPos(ImVec2(start.x, start.y + 4));
    if (!live_error.empty()) {
        ImGui::TextColored(fore_red, "%s", fit(live_error, span).c_str());
        return;
    }
    ImGui::TextColored(fore_muted, "%s",
                       fit(trunk ? "This Line is shared: its Central Office links the workstations listed below."
                                 : "A Line on a Trunk is shared with other workstations through a Central Office. This Line has no Trunk.",
                           span)
                           .c_str());
}

// The workstations of the Line, this one first, each with the Extensions it
// brings.
void team_stations(float width) {
    const auto stations = line_stations();
    const char *const ours = "this workstation";
    int column = cells("WORKSTATION");
    for (const auto &s : stations) column = std::max(column, cells(s.name.empty() ? ours : s.name));
    column = std::min(column, std::max(12, static_cast<int>(width) / 2 - 2)) + 2;
    const int rest = std::max(8, static_cast<int>(width) - column - 1);
    auto *draw = ImGui::GetWindowDrawList();
    const ImU32 text = ImGui::GetColorU32(ImGuiCol_Text);
    {
        const ImVec2 at = ImGui::GetCursorScreenPos();
        ImGui::Dummy(ImVec2(std::max(1.f, width - 1), 1));
        draw->AddText(at, fore_muted, "WORKSTATION");
        draw->AddText(ImVec2(at.x + column, at.y), fore_muted, "EXTENSIONS");
    }
    for (const auto &s : stations) {
        const auto lines = s.extensions.empty() ? std::vector<std::string>{"none"} : wrap_lines(team_names(s.extensions), rest);
        const ImVec2 at = ImGui::GetCursorScreenPos();
        ImGui::Dummy(ImVec2(std::max(1.f, width - 1), static_cast<float>(lines.size())));
        if (!ImGui::IsItemVisible()) continue;
        draw->AddText(at, s.name.empty() ? ImU32(fore_blue) : text, fit(s.name.empty() ? ours : s.name, column - 2).c_str());
        for (size_t i = 0; i < lines.size(); ++i)
            draw->AddText(ImVec2(at.x + column, at.y + i), s.extensions.empty() ? ImU32(fore_muted) : text, lines[i].c_str());
    }
    ImGui::Dummy(ImVec2(1, 1));
    ImGui::PushStyleColor(ImGuiCol_Text, static_cast<ImVec4>(fore_muted));
    ImGui::TextWrapped("%s", trunk_lamp.empty() ? "This Line has no Trunk, and so no other workstations."
                                                : "Of another workstation the board knows the Extensions the Trunk brings, and nothing more.");
    ImGui::Dummy(ImVec2(1, 1));
    ImGui::TextWrapped("%s", "Every single step of joining, hosting and keys is also a form in the Frame room, for repair and unusual setups. "
                             "Going there leaves this room, and the admin desk locks unless its page is waiting for something.");
    ImGui::PopStyleColor();
    advanced_button(OfTeam);
}

// ---------------------------------------------------------------- the room

int team_footer_rows = 1;

// With width and height for all of it: the stages across the top, the
// workstations under them at the left, Team administration at the right.
// On a narrower or lower terminal Team administration has the room.
void draw_team_room(int width, int top, int height) {
    const bool full = width >= 108 && height >= 30;
    const int strip_h = full ? 9 : 0, stations_w = full ? std::max(40, std::min(56, width / 3)) : 0;
    const std::string line = pbx_label(live_line) ? live_line.substr(std::strlen("PBX · ")) : live_line;
    if (full) {
        if (begin_room_pane(" Team room", ("Team · " + line).c_str(), ImVec2(0, static_cast<float>(top)),
                            ImVec2(static_cast<float>(width - 1), static_cast<float>(strip_h)))) {
            const auto origin = ImGui::GetWindowPos();
            const float inner = width - 1 - 5.f;
            if (begin_body("##stages", ImVec2(origin.x + 4, origin.y + 2), ImVec2(inner, strip_h - 3.f))) team_strip(inner - 1);
            end_body();
        }
        end_room_pane();
        if (begin_room_pane(" Team workstations", "Workstations of this Line", ImVec2(0, static_cast<float>(top + strip_h)),
                            ImVec2(static_cast<float>(stations_w), static_cast<float>(height - strip_h)))) {
            const auto origin = ImGui::GetWindowPos();
            const float inner = stations_w - 5.f;
            if (begin_body("##stations", ImVec2(origin.x + 4, origin.y + 2), ImVec2(inner, std::max(1.f, height - strip_h - 3.f)))) {
                ImGui::PushTextWrapPos(inner - 2);
                team_stations(inner - 3);
                ImGui::PopTextWrapPos();
            }
            end_body();
        }
        end_room_pane();
    }
    const int pane_w = width - 1 - stations_w, pane_h = height - strip_h;
    if (begin_room_pane(" Team administration", team_pane_title, ImVec2(static_cast<float>(stations_w), static_cast<float>(top + strip_h)),
                        ImVec2(static_cast<float>(pane_w), static_cast<float>(pane_h)))) {
        const auto origin = ImGui::GetWindowPos();
        const float inner = pane_w - 5.f;
        DialogFooter footer;
        // A blank row on each side of the row of buttons, as in a dialog.
        const int rows = std::max(1, std::min(team_footer_rows, (pane_h - 6) / 3));
        if (begin_body("##page", ImVec2(origin.x + 4, origin.y + 2), ImVec2(inner, std::max(1.f, pane_h - 4.f - 2 * rows)))) {
            ImGui::PushTextWrapPos(inner - 2);
            team_form(footer);
            ImGui::PopTextWrapPos();
        }
        end_body();
        team_footer_rows = footer.draw(origin.x + 3, origin.y + pane_h - 3, inner - 4, rows);
    }
    end_room_pane();
}
