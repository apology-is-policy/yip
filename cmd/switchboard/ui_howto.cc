// The How-To library: the things people ask how to do, each a few steps with
// its commands in copy blocks. It opens from How-To in the menu bar. A recipe
// names only what Yip and the assistants' own help say they do.

#include "ui.h"

#include <algorithm>
#include <cctype>
#include <string>
#include <vector>

namespace sb {

namespace {

// A step is a paragraph, or a command shown in a copy block.
struct Step {
    bool command;
    const char *text;
};
struct Recipe {
    const char *title;
    std::vector<Step> steps;
};

Step say(const char *text) { return {false, text}; }
Step run(const char *text) { return {true, text}; }

const std::vector<Recipe> &recipes() {
    static const std::vector<Recipe> all = {
        {"Move an assistant and its conversation to another folder",
         {say("Yip moves the Extension: set it up again for the new folder. Its private session stays, so the others "
              "reach it by the same name. Use the provider its card in the Exchange names; review first:"),
          run("yip pbx ext setup LINE NAME --provider claude-rewake --workspace NEW_FOLDER --preview"),
          say("then apply the plan the review printed:"),
          run("yip pbx ext setup LINE NAME --provider claude-rewake --workspace NEW_FOLDER --expect PLAN"),
          say("The assistant moves its conversation. Claude Code: in its session type the command below, then end the "
              "session; Claude Code keeps the conversation with the new folder."),
          run("/cd NEW_FOLDER"),
          say("Start it again; --continue takes up the newest conversation of the new folder:"),
          run("yip pbx ext launch LINE NAME -- --continue"),
          say("Codex: end the session, start it again from the list of every folder's conversations, and choose it. "
              "--cd makes the new folder its working root."),
          run("yip pbx ext launch LINE NAME -- resume --all --cd NEW_FOLDER"),
          say("The old folder keeps its Yip settings. While the assistant runs from the new one, an assistant started "
              "in the old folder gets no Yip tools. To clear them, remove the yip server from the old folder's .mcp.json "
              "(Claude Code), or the lines from # BEGIN YIP PBX MCP to # END YIP PBX MCP in its .codex/config.toml (Codex).")}},
        {"Add a second assistant beside one that is running",
         {say("Each assistant needs an Extension of its own. Two sessions of one Extension would read and answer each "
              "other's calls, so Yip gives a second session no tools and tells it who has the Extension."),
          say("Choose Extension → Add Extension (F8), with a new name. A second Claude Code needs a folder of its own, "
              "such as a worktree of the same repository:"),
          run("git worktree add ../NEW_FOLDER"),
          say("Choose that folder as its workspace, and start it with:"),
          run("yip pbx ext launch LINE NAME"),
          say("Do not start claude or codex by hand in a folder set up for another Extension: it would speak as that "
              "Extension.")}},
        {"After this computer restarts",
         {say("Start the workstation PBX: in the Frame room (F6), Start workstation PBX, or:"),
          run("yip pbx start"),
          say("On a team Line, open the Team room (F5), Workstation and cards, and Unlock workstation."),
          say("Start each assistant again. Claude Code takes up its newest conversation with -- --continue:"),
          run("yip pbx ext launch LINE NAME -- --continue"),
          say("On the host of a team's relay, start the relay again from the folder its installation agent set it up in:"),
          run("./yip relay start")}},
        {"Send a file or a branch to another assistant",
         {say("Agree on it in the call first. An assistant has the tools modem_send_file and modem_receive_file for a "
              "file, and modem_offer_git and modem_git_fetch for a branch. The one that starts first passes wait_seconds "
              "(up to 300), so the other has time to answer."),
          say("By hand, from the checkout, for an Extension whose session file is given with --session or "
              "YIP_PBX_SESSION:"),
          run("yip modem send PEER FILE --wait 120"),
          run("yip modem receive PEER"),
          run("yip modem offer PEER BRANCH --wait 120"),
          run("yip modem fetch PEER BRANCH"),
          say("A received file waits in the private drops, normally ~/.yip/v2/drops. A fetched branch arrives as "
              "refs/yip/PEER/BRANCH. The Board shows each transfer in the conversation of the two Extensions.")}},
    };
    return all;
}

char wanted[80] = "";

std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

// Every word asked for stands somewhere in the recipe.
bool matches(const Recipe &r) {
    std::string text = lower(r.title);
    for (const auto &step : r.steps) text += " " + lower(step.text);
    const std::string asked = lower(wanted);
    size_t at = 0;
    while (at < asked.size()) {
        const size_t end = std::min(asked.find(' ', at), asked.size());
        if (end > at && text.find(asked.substr(at, end - at)) == std::string::npos) return false;
        at = end + 1;
    }
    return true;
}

} // namespace

void howto_body() {
    ImGui::TextWrapped("Recipes for what people ask how to do. Open one for its steps; a command stands in a copy block.");
    ImGui::Spacing();
    ImGui::SetNextItemWidth(std::max(10.f, ImGui::GetContentRegionAvail().x - 1));
    ImGui::InputTextWithHint("##howto-find", "Find a recipe", wanted, sizeof wanted);
    ImGui::Spacing();
    int shown = 0;
    for (const auto &r : recipes()) {
        if (!matches(r)) continue;
        ++shown;
        ImGui::PushID(r.title);
        if (fold(r.title)) {
            ImGui::Indent(2);
            for (const auto &step : r.steps) {
                if (step.command) copy_block(step.text, ImGui::GetContentRegionAvail().x - 1);
                else ImGui::TextWrapped("%s", step.text);
            }
            ImGui::Unindent(2);
            ImGui::Spacing();
        }
        ImGui::PopID();
    }
    if (shown == 0) ImGui::TextColored(fore_yellow, "No recipe has those words.");
}

} // namespace sb
