// Team's private helper supplies the current form, including the actions valid
// after a retry. Native inputs and navigation use the same pane as other views.
struct TeamField {
    std::string label;
    std::array<char, 4096> value{};
    bool secret;
};
std::vector<TeamField> team_fields;
std::vector<std::pair<std::string, std::string>> team_buttons;
std::string team_title, team_detail, team_error, team_copy, team_request;
bool team_waiting = false, team_unlocked = false;
void team_wipe(std::string &s) {
    for (size_t i = 0; i < s.size(); ++i) s[i] = 0;
    s.clear();
}
ImGuiID team_secret_id = 0;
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
    if (!team_title.empty()) ImGui::TextColored(fore_yellow, "%s", team_title.c_str());
    divider();
    if (!team_detail.empty()) ImGui::TextWrapped("%s", team_detail.c_str());
    if (!team_copy.empty()) {
        ImGui::Spacing();
        ImGui::TextWrapped("%s", team_copy.c_str());
        if (ImGui::Button("Copy command")) team_request = "@copy";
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
