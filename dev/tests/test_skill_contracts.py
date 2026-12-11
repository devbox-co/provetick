"""Static checks that the agent and skill texts keep the report and evidence contracts.

Run:  cd plugins/harness && python3 -m unittest discover -s ../../dev/tests -p 'test_skill_contracts.py' -v

- Every agents/*.md ends with `## Output contract`: verdict first, numbered `file:line` findings,
  a word cap, no restating the brief.
- The verifier's contract still carries the five headings hooks/subagent-stop.py demands
  (checked with the hook's own missing_sections, so a change on either side fails here).
- The ticket skill is a thin router (0.4.0): short description with the trigger phrases, the
  model-invoked skills by `harness:` name, the user-invoked ones as slash commands for the human,
  mode rules, durable state, phase boundaries; no removed skill or subcommand.
- The PR evidence footer is defined in the ticket's deliver reference with fixed keys (0.4.0: moved
  there from ship-handoff) and referenced by dev/skills/improve-harness and the playbook.
- Every SKILL.md is within the size budget (bin/harness-check sizes).
"""

import glob
import importlib.machinery
import importlib.util
import os
import re
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN = os.path.normpath(os.path.join(HERE, "..", "..", "plugins", "harness"))   # tests live in dev/tests
REPO_ROOT = os.path.dirname(os.path.dirname(PLUGIN))
# The public copy ships without dev/skills, dev/docs, dev/upstream-sync and dev/upstream-map.json:
# checks of those source-repo files run only where they exist.
SOURCE_ONLY = "source repo only: not in the public copy"
HAVE_UPSTREAM_SYNC = os.path.isfile(os.path.join(REPO_ROOT, "dev", "upstream-sync"))
HAVE_ADMIN_STATS_DOC = os.path.isfile(os.path.join(REPO_ROOT, "dev", "docs", "ADMIN-STATS.md"))
AGENTS = sorted(glob.glob(os.path.join(PLUGIN, "agents", "*.md")))
CONTRACT = "## Output contract"
FOOTER_OPEN = "<!-- harness-evidence v1 -->"
FOOTER_CLOSE = "<!-- /harness-evidence -->"
FOOTER_KEYS = ["Ticket", "Mode", "Commit", "AC", "Verify", "Reviewer", "Risks", "Rollback",
               "Not verified"]
MAX_WORDS = 500


def read(rel):
    with open(os.path.join(PLUGIN, rel), encoding="utf-8") as fh:
        return fh.read()


def read_path(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def h2_outside_fences(text):
    out, fenced = [], False
    for line in text.splitlines():
        if line.startswith("```"):
            fenced = not fenced
        elif not fenced and line.startswith("## "):
            out.append(line.strip())
    return out


def contract_section(text):
    i = text.find(CONTRACT)
    return text[i:] if i >= 0 else ""


def load_subagent_stop():
    path = os.path.join(PLUGIN, "hooks", "subagent-stop.py")
    spec = importlib.util.spec_from_file_location("harness_subagent_stop", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AgentOutputContract(unittest.TestCase):
    def test_every_agent_is_covered(self):
        names = {os.path.basename(p)[:-3] for p in AGENTS}
        self.assertTrue({"scout", "worker", "verifier", "code-reviewer", "security-reviewer",
                         "escalate"} <= names, names)

    def test_contract_is_the_last_section(self):
        for path in AGENTS:
            with self.subTest(agent=os.path.basename(path)):
                text = read_path(path)
                heads = h2_outside_fences(text)
                self.assertTrue(heads, "no ## section")
                self.assertEqual(heads[-1], CONTRACT)

    def test_contract_shape(self):
        for path in AGENTS:
            with self.subTest(agent=os.path.basename(path)):
                sec = contract_section(read_path(path))
                self.assertIn("The first line is the", sec)
                self.assertIn("numbered", sec)
                self.assertIn("`file:line`", sec)
                self.assertRegex(sec, r"(?i)no restating the brief")
                self.assertRegex(sec, r"(?i)no pleasantries")
                m = re.search(r"At most (\d+) words", sec)
                self.assertIsNotNone(m, "no word cap")
                self.assertLessEqual(int(m.group(1)), MAX_WORDS)
                block = re.search(r"```\n(.*?)\n```", sec, re.S)
                self.assertIsNotNone(block, "no fenced output shape")
                first = block.group(1).splitlines()[0]
                self.assertRegex(first, r"^(Verdict|Overall verdict|Answer|Status):")

    def test_reviewers_put_the_verdict_first_only(self):
        for name in ("code-reviewer", "security-reviewer"):
            with self.subTest(agent=name):
                text = read("agents/%s.md" % name)
                self.assertEqual(text.count("Verdict: APPROVE | WARNING | BLOCK"), 1)

    def test_verifier_contract_satisfies_the_subagent_stop_hook(self):
        hook = load_subagent_stop()
        sec = contract_section(read("agents/verifier.md"))
        block = re.search(r"```\n(.*?)\n```", sec, re.S).group(1)
        self.assertEqual(hook.missing_sections(block), [])
        self.assertTrue(block.startswith("Overall verdict:"))
        self.assertIn("SubagentStop", sec)

    def test_hook_still_rejects_a_report_without_the_headings(self):
        hook = load_subagent_stop()
        self.assertEqual(len(hook.missing_sections("Overall verdict: PASS - looks fine")), 5)



TICKET = "skills/ticket/SKILL.md"
TICKET_DIR = os.path.join(PLUGIN, "skills", "ticket")


def ticket_texts():
    out = {}
    for root, _, files in os.walk(TICKET_DIR):
        for name in files:
            out[os.path.relpath(os.path.join(root, name), PLUGIN)] = read_path(os.path.join(root, name))
    return out


class TicketRouter(unittest.TestCase):
    """0.4.0: /harness:ticket is a thin router over the skills (plan: the new flow). It resumes or
    creates the ticket before any skill runs, keeps the mode rules, routes bug and feature work, and
    finishes with verify, review, done-check, a draft PR and a retro suggestion."""

    def setUp(self):
        text = read(TICKET)
        self.fm = text.split("\n---\n", 1)[0]
        self.body = text.split("\n---\n", 1)[1]
        self.desc = re.search(r"^description: (.*)$", self.fm, re.M).group(1)

    def test_description_is_short_and_keeps_the_triggers(self):
        self.assertLessEqual(len(self.desc.split()), 50)
        for phrase in ("bug", "feature", "support ticket", "migration", "dependency change", "screenshot",
                       '"fix this"', '"investigate"', '"why is X not working"', '"look into"', '"implement"',
                       "plan", "compaction"):
            self.assertIn(phrase, self.desc)

    def test_body_is_a_router(self):
        self.assertLessEqual(len(self.body.split()), 450)
        self.assertNotIn("## The loop", self.body)

    def test_routes_to_the_model_invoked_skills(self):
        for name in ("diagnosing-bugs", "grilling", "domain-modeling", "prototype", "tdd", "review"):
            self.assertIn("`harness:%s`" % name, self.body)
        self.assertLess(self.body.index("harness:grilling"), self.body.index("harness:tdd"))

    def test_large_work_goes_to_the_human_typed_commands(self):
        for name in ("to-spec", "to-tickets", "implement", "retro", "handoff"):
            self.assertIn("`/harness:%s`" % name, self.body)
            self.assertNotIn("`harness:%s`" % name, self.body)   # user-invoked: the model cannot call it
        self.assertIn("you cannot start them", self.body)
        order = [self.body.index("`/harness:%s`" % n) for n in ("to-spec", "to-tickets", "implement")]
        self.assertEqual(order, sorted(order))

    def test_state_modes_and_finish(self):
        for part in ("ticket-state summary", "next_action", "create <id>", "before any skill below runs",
                     "raise it, never lower it", "approve <id> plan --user-quote", "`AUTONOMY: on`",
                     "Never relay an approval", "verify --<tier> --ticket <id>", "Exit 3 is not a pass",
                     "check-ac", "ticket-state done-check <id>", "draft PR", "merge is not deploy",
                     "harness-propose", "never run `apply` yourself", "answer, not an edit"):
            self.assertIn(part, self.body)

    def test_phase_boundaries_in_order(self):
        sec = self.body[self.body.index("## Phase boundaries"):]
        order = [sec.index(w) for w in ("**continue**", "**clear**", "`/harness:handoff`", "**subagent**",
                                        "**compact**")]
        self.assertEqual(order, sorted(order))
        self.assertIn("Never compact mid-phase", sec)

    def test_links_resolve_and_removed_references_are_gone(self):
        for link in re.findall(r"\]\((references/[^)#]+)", self.body):
            self.assertTrue(os.path.isfile(os.path.join(TICKET_DIR, link)), link)
        for gone in ("reproduce-and-grill.md", "harvest.md", "parallel-agents.md"):
            self.assertFalse(os.path.exists(os.path.join(TICKET_DIR, "references", gone)), gone)

    def test_no_removed_skill_or_subcommand_is_named(self):
        for rel, text in ticket_texts().items():
            for word in ("ship-handoff", "cross-verify", "docs-change", "supervisor", "harness:learn",
                         "record-failure", "raise-budget", "uncheck-ac", "reindex", "attention [",
                         "`attention`", "HARVEST", "Harvest", "improve-harness"):
                with self.subTest(file=rel, word=word):
                    self.assertNotIn(word, text)

    def test_deliver_has_the_pr_shape(self):
        text = read("skills/ticket/references/deliver.md")
        for part in ("## Summary", "## Evidence", "**Before:**", "**After:**", "## Merge Danger", "**Door:**",
                     "**Blast Radius:**", "one-way", "two-way", "pull_request_template", "**Rollback:**",
                     "**Deploy:**", "secret-scan --staged", "harness-gh pr create --draft",
                     "adapted from mattpocock/skills@de544d8 skills/engineering/pr/SKILL.md"):
            self.assertIn(part, text)
        self.assertLess(text.index("## Merge Danger"), text.index(FOOTER_OPEN))

    def test_state_reference_names_the_kinds_and_the_paperwork_rule(self):
        state = read("skills/ticket/references/state.md")
        for part in ("--kind spec\\|map\\|task", "--parent <id>", "ready [--mine\\|--all] [--parent <id>]",
                     "`paths.decisions`", "keeps it valid", "A spec or map is done when no child is open"):
            self.assertIn(part, state)


class CriticSpecRouteTests(unittest.TestCase):
    """0.4.0 critic fixes B2 and 9: the router's task ticket is closed as SPLIT when large work
    becomes a spec (a task cannot become a spec), spec work comes back to the router for Finish and
    Deliver, and the router names the other user-invoked skills and the context rule."""

    def setUp(self):
        self.router = read("skills/ticket/SKILL.md").split("\n---\n", 1)[1]

    def test_to_spec_closes_the_routers_task_ticket_as_split(self):
        text = read("skills/to-spec/SKILL.md")
        self.assertIn('ticket-state append <task-id> plan "SPLIT: continued as spec <spec-id>"', text)
        self.assertIn("ticket-state set <task-id> status=abandoned", text)
        large = [ln for ln in self.router.splitlines() if "**large**" in ln][0]
        self.assertIn("SPLIT", large)

    def test_a_spec_returns_to_the_router_for_finish_and_deliver(self):
        line = [ln for ln in self.router.splitlines() if ln.startswith("**A spec**")][0]
        self.assertIn("`/harness:implement`", line)
        self.assertIn("integration branch", line)
        impl = read("skills/implement/SKILL.md")
        self.assertIn("Finish and Deliver run on the spec", impl)

    def test_router_names_the_other_skills_and_the_context_rule(self):
        for name in ("/harness:wayfinder", "/harness:architecture", "/harness:to-questionnaire"):
            self.assertIn("`%s`" % name, self.router)
        self.assertIn("`harness:wizard`", self.router)
        self.assertNotIn("`/harness:wizard`", self.router)
        self.assertIn("One context for grilling, spec and tickets; clear before each `/harness:implement`",
                      self.router)


class CriticTextTests(unittest.TestCase):
    """0.4.0 critic fixes 4-8 and 10: texts restored from or credited to upstream."""

    def test_prototype_logic_files_are_force_added_by_the_lead(self):
        text = read("skills/prototype/SKILL.md")
        self.assertIn("git add -f <file>", text)
        self.assertIn("`paths.scratch` is git-ignored", text)

    def test_adr_short_form_and_mandatory_fields(self):
        text = read("skills/domain-modeling/ADR-FORMAT.md")
        self.assertIn("A record can be a single paragraph.", text)
        self.assertIn("Mandatory: `Status`, `Date`, `Decided by`, `Context` and `Decision`", text)
        self.assertIn("delete the optional sections you do not fill", text)

    def test_grilling_is_stateless_outside_a_ticket(self):
        text = read("skills/grilling/SKILL.md")
        sec = text[text.index("## Record as you go"):text.index("## Inside a ticket")]
        self.assertIn("Write files only inside a ticket, or when `.claude/harness-profile.json` sets", sec)
        self.assertIn("stay stateless", sec)

    def test_to_tickets_keeps_paths_in_scope_only(self):
        self.assertIn("Avoid specific file paths in ticket text; paths belong only in `--scope`.",
                      read("skills/to-tickets/SKILL.md"))

    def test_wayfinder_research_follows_primary_sources(self):
        text = read("skills/wayfinder/SKILL.md")
        research = [ln for ln in text.splitlines() if ln.startswith("- **Research**")][0]
        self.assertIn("primary source", research)
        self.assertIn("cite", research)
        self.assertIn("one cited Markdown file in the ticket's scratch folder", research)

    def test_pr_credit_is_carried_and_the_light_path_uses_the_pr_shape(self):
        deliver = read("skills/ticket/references/deliver.md").splitlines()
        self.assertIn("Dex Horthy", deliver[2])
        self.assertIn("show-me", deliver[2])
        notice = read("NOTICE")
        self.assertIn("https://github.com/humanlayer/humanlayer", notice)
        self.assertIn("almost word for word", notice)
        self.assertIn("deliver.md#pr-body", read("skills/ticket/references/light-path.md"))


class TrialFixTests(unittest.TestCase):
    """0.4.0 A/B trial fixes T-a..T-d."""

    def test_unset_glossary_is_skipped_not_asked(self):
        for rel in ("skills/grilling/SKILL.md", "skills/domain-modeling/SKILL.md"):
            text = read(rel)
            self.assertIn("When `paths.glossary` is unset, do not ask", text, rel)
            self.assertIn("`/harness:setup`", text, rel)
            self.assertNotIn("ask the user where", text, rel)

    def test_review_waits_for_every_reviewer(self):
        sec = read("skills/review/SKILL.md").split("### 4.", 1)[1].split("### 5.", 1)[0]
        self.assertIn("Never end your turn while a reviewer runs", sec)
        self.assertIn("no `run_in_background`", sec)
        self.assertIn("wait for every report", sec)

    def test_router_finish_archives_with_the_archive_command(self):
        body = read("skills/ticket/SKILL.md").split("\n---\n", 1)[1]
        fin = body.split("## 4. Finish", 1)[1].split("## Phase boundaries", 1)[0]
        self.assertIn("`set <id> status=done`", fin)
        self.assertIn("`ticket-state archive <id>`", fin)
        self.assertIn("never `set phase=archive`", fin)

    def test_schema_names_docs_lint_for_decisions(self):
        schema = read("schemas/harness-profile.schema.json")
        self.assertNotIn("brain-ids new decision", schema)
        self.assertIn("docs-lint ids new decision", schema)


class EvidenceFooter(unittest.TestCase):
    """The footer is defined in the ticket deliver reference (0.4.0: moved there from ship-handoff)."""

    def footer(self):
        text = read("skills/ticket/references/deliver.md")
        start = text.index(FOOTER_OPEN)
        end = text.index(FOOTER_CLOSE, start)
        return text[start + len(FOOTER_OPEN):end].strip().splitlines()

    def test_defined_with_fixed_keys_in_order(self):
        keys = [line.split(":", 1)[0] for line in self.footer()]
        self.assertEqual(keys, FOOTER_KEYS)

    def test_referenced_by_the_delivering_skills(self):
        for rel in ("skills/ticket/references/deliver.md", "../../dev/skills/improve-harness/SKILL.md",
                    "PLAYBOOK.md"):
            if rel.startswith("../../dev/") and not os.path.exists(os.path.join(PLUGIN, rel)):
                continue   # SOURCE_ONLY: dev/skills is not in the public copy
            with self.subTest(file=rel):
                self.assertIn(FOOTER_OPEN, read_path(os.path.normpath(os.path.join(PLUGIN, rel))))

    def test_work_without_a_ticket_has_a_footer_form(self):
        self.assertIn("`Ticket: none (issues #N)`", read("skills/ticket/references/deliver.md"))

    def test_body_is_secret_scanned(self):
        self.assertIn("secret-scan --paths <body file>", read("skills/ticket/references/deliver.md"))

    def test_a_filled_footer_parses(self):
        body = "\n".join([
            "What and why", "", FOOTER_OPEN, "Ticket: T-1", "Mode: lean (risk normal)",
            "Commit: 0123abc", "AC: AC1 PASS - verify --app --ticket T-1 exit 0",
            "AC: AC2 PASS - tests/test_x.py::test_y fails before, passes after",
            "Verify: app PASS - verify --app --ticket T-1 exit 0",
            "Reviewer: code-reviewer APPROVE round 1", "Risks: none", "Rollback: revert the commit",
            "Not verified: none", FOOTER_CLOSE])
        fields = parse_footer(body)
        self.assertEqual(set(fields), set(FOOTER_KEYS))
        self.assertEqual(len(fields["AC"]), 2)
        self.assertIsNone(parse_footer("no footer here"))


def parse_footer(body):
    m = re.search(re.escape(FOOTER_OPEN) + r"\n(.*?)\n" + re.escape(FOOTER_CLOSE), body, re.S)
    if not m:
        return None
    fields = {}
    for line in m.group(1).splitlines():
        key, _, value = line.partition(": ")
        if key not in FOOTER_KEYS or not value.strip():
            raise ValueError("bad footer line: %s" % key)
        fields.setdefault(key, []).append(value.strip())
    return fields


ROUND_FORMAT = ("❓ **Q1** - **<question title>**: <question body, might be multiple paragraphs, "
                "including multiple choices>\n\n➡️ <your recommended answer>\n\n---\n\n❓ **Q2** - "
                "**<question title>**: <question body, might be multiple paragraphs, including multiple choices>\n\n➡️ <your recommended answer>")


class GrillingRules(unittest.TestCase):
    """0.4.0: grilling is the upstream skill (round format, frontier, every fact looked up, no
    "don't block") plus a short record-as-you-go and ticket section that writes to the profile's
    paths and to the ticket with ticket-state."""

    def setUp(self):
        self.skill = read("skills/grilling/SKILL.md")

    def test_round_format_unchanged(self):
        block = re.search(r"```\n(.*?)\n```", self.skill, re.S)
        self.assertIsNotNone(block)
        self.assertEqual(block.group(1), ROUND_FORMAT)
        self.assertIn('Word each question so "yes" accepts your recommended answer.', self.skill)

    def test_upstream_done_line_and_no_dont_block(self):
        self.assertIn("every fact looked up", self.skill)
        self.assertNotIn("Don't block", self.skill)
        self.assertNotIn("Do not block", self.skill)

    def test_reference_file_is_gone(self):
        self.assertFalse(os.path.exists(os.path.join(PLUGIN, "skills", "grilling", "references")))

    def test_records_as_it_goes_to_the_profile_paths(self):
        self.assertIn("## Record as you go", self.skill)
        self.assertIn("`paths.glossary`", self.skill)
        self.assertIn("`paths.decisions`", self.skill)
        self.assertIn("`docs-lint ids new decision <slug>`", self.skill)
        self.assertNotIn("docs/adr", self.skill)

    def test_ticket_mode_rules_are_short_and_complete(self):
        sec = self.skill[self.skill.index("## Inside a ticket"):]
        self.assertLessEqual(len([l for l in sec.splitlines() if l.strip()]), 15)
        self.assertIn("**Every mode:** an open decision is never resolved alone.", sec)
        self.assertIn("until the frontier is empty", sec)
        self.assertIn("confirm the scope and the riskiest decision", sec)
        self.assertIn("ticket-state append <id> progress", sec)
        self.assertIn("ASSUMPTIONS: none left", sec)
        self.assertIn("DECISIONS:", sec)


MODEL_SKILLS = ["grilling", "domain-modeling", "codebase-design", "tdd", "diagnosing-bugs",
                "prototype", "review", "wizard", "writing-for-agents"]
USER_SKILLS = ["to-spec", "to-tickets", "implement", "architecture", "retro", "wayfinder",
               "handoff", "to-questionnaire", "wait-what"]
OUR_AGENTS = ["code-reviewer", "verifier", "security-reviewer", "worker", "scout", "escalate"]
REMOVED = ["cross-verify", "ship-handoff", "harness:learn", "/harness:learn", "docs-change",
           "supervisor"]
HEADER = "adapted from mattpocock/skills@de544d8 skills/"
TICKET_STATE_COMMANDS = {"create", "next-id", "show", "set", "add-ac", "check-ac", "append", "review",
                         "done-check", "depend", "ready", "claim", "release", "list", "approve",
                         "validate", "summary", "archive"}


def frontmatter_of(rel):
    text = read(rel)
    assert text.startswith("---\n"), rel
    block = text.split("\n---\n", 1)[0][4:]
    fm = {}
    for line in block.splitlines():
        key, sep, value = line.partition(": ")
        assert sep, "%s: not a key: value line: %r" % (rel, line)
        fm[key] = value
    return fm, text.split("\n---\n", 1)[1]


def skill_files(name):
    out = []
    for root, _, files in os.walk(os.path.join(PLUGIN, "skills", name)):
        out += [os.path.join(root, f) for f in files]
    return sorted(out)


class SkillSet(unittest.TestCase):
    """0.4.0: the adapted skills. Valid frontmatter, description limits, user-invoked ones closed to
    the model, the adaptation header and NOTICE, no reference to a removed skill."""

    def test_every_skill_exists_with_its_name(self):
        for name in MODEL_SKILLS + USER_SKILLS:
            with self.subTest(skill=name):
                fm, _ = frontmatter_of("skills/%s/SKILL.md" % name)
                self.assertEqual(fm["name"], name)
                self.assertTrue(fm["description"].strip())
                self.assertLessEqual(set(fm), {"name", "description", "argument-hint",
                                               "disable-model-invocation"})

    def test_descriptions_parse_as_plain_yaml(self):
        for rel in ["skills/%s/SKILL.md" % n for n in MODEL_SKILLS + USER_SKILLS] + \
                   ["agents/%s.md" % n for n in OUR_AGENTS]:
            with self.subTest(file=rel):
                desc = frontmatter_of(rel)[0]["description"]
                if not desc.startswith('"'):
                    self.assertNotIn(": ", desc)
                    self.assertNotIn(" #", desc)

    def test_model_invoked_descriptions_are_short(self):
        for name in MODEL_SKILLS:
            with self.subTest(skill=name):
                fm, _ = frontmatter_of("skills/%s/SKILL.md" % name)
                self.assertLessEqual(len(fm["description"].split()), 30)
                self.assertNotIn("disable-model-invocation", fm)

    def test_user_invoked_skills_are_closed_to_the_model(self):
        for name in USER_SKILLS:
            with self.subTest(skill=name):
                fm, _ = frontmatter_of("skills/%s/SKILL.md" % name)
                self.assertEqual(fm.get("disable-model-invocation"), "true")
                self.assertLessEqual(len(fm["description"].split()), 30)

    def test_agent_descriptions_are_short(self):
        for name in OUR_AGENTS:
            with self.subTest(agent=name):
                self.assertLessEqual(len(frontmatter_of("agents/%s.md" % name)[0]["description"].split()), 15)

    def test_every_copied_file_has_the_adaptation_header(self):
        for name in MODEL_SKILLS + USER_SKILLS:
            for path in skill_files(name):
                with self.subTest(file=os.path.relpath(path, PLUGIN)):
                    text = read_path(path)
                    if path.endswith(".md"):
                        body = text.split("\n---\n", 1)[1] if text.startswith("---\n") else text
                        first = body.lstrip("\n").splitlines()[0]
                        self.assertTrue(first.startswith("<!-- " + HEADER), first)
                        self.assertTrue(first.endswith(", MIT; see NOTICE -->"), first)
                    else:
                        self.assertIn("# " + HEADER, "\n".join(text.splitlines()[:3]))

    def test_notice_carries_the_licence_and_lists_the_adapted_files(self):
        notice = read("NOTICE")
        self.assertIn("MIT License", notice)
        self.assertIn("Copyright (c) 2026 Matt Pocock", notice)
        self.assertIn("THE SOFTWARE IS PROVIDED \"AS IS\"", notice)
        for name in MODEL_SKILLS + USER_SKILLS:
            for path in skill_files(name):
                self.assertIn("- " + os.path.relpath(path, PLUGIN), notice)
        self.assertIn("- skills/ticket/references/deliver.md", notice)   # the PR body shape (upstream pr)

    def test_no_skill_or_agent_names_a_removed_skill(self):
        files = [p for n in MODEL_SKILLS + USER_SKILLS for p in skill_files(n)] + \
                [os.path.join(PLUGIN, "agents", "%s.md" % n) for n in OUR_AGENTS]
        for path in files:
            text = read_path(path)
            for word in REMOVED:
                with self.subTest(file=os.path.relpath(path, PLUGIN), word=word):
                    self.assertNotIn(word, text)

    def test_a_user_invoked_skill_is_never_called_through_the_skill_tool(self):
        for name in MODEL_SKILLS + USER_SKILLS:
            text = read("skills/%s/SKILL.md" % name)
            for user in USER_SKILLS:
                with self.subTest(skill=name, calls=user):
                    self.assertNotRegex(text, r'Skill tool with [`"]harness:%s\b' % user)

    def test_skills_only_use_ticket_state_commands_that_exist(self):
        for name in MODEL_SKILLS + USER_SKILLS:
            for path in skill_files(name):
                for cmd in re.findall(r"ticket-state ([a-z][a-z-]*)", read_path(path)):
                    with self.subTest(file=os.path.relpath(path, PLUGIN), cmd=cmd):
                        self.assertIn(cmd, TICKET_STATE_COMMANDS)

    def test_decisions_and_glossary_use_the_profile_paths(self):
        for name in MODEL_SKILLS + USER_SKILLS:
            for path in skill_files(name):
                text = read_path(path).replace("never create `docs/adr/`", "").replace("Never create `docs/adr/`", "")
                with self.subTest(file=os.path.relpath(path, PLUGIN)):
                    self.assertNotIn("docs/adr", text)
        dm = read("skills/domain-modeling/SKILL.md")
        self.assertIn("`paths.glossary`", dm)
        self.assertIn("`paths.decisions`", dm)
        self.assertIn("docs-lint ids new decision <slug>", read("skills/domain-modeling/ADR-FORMAT.md"))
        self.assertIn("never create `docs/adr/`", dm)


class SkillBehaviours(unittest.TestCase):
    def test_tdd_records_the_red_run(self):
        self.assertIn("verify --fail-first --ticket <id>", read("skills/tdd/SKILL.md"))

    def test_diagnosing_bugs_records_the_red_command_as_the_reproduction(self):
        text = read("skills/diagnosing-bugs/SKILL.md")
        self.assertIn('ticket-state append <id> evidence "REPRODUCED:', text)
        self.assertIn("verify --fail-first --ticket <id>", text)
        self.assertIn("No red-capable command, no Phase 2", text)
        self.assertTrue(os.access(os.path.join(PLUGIN, "skills", "diagnosing-bugs", "scripts",
                                               "hitl-loop.template.sh"), os.X_OK))

    def test_prototype_keeps_a_ticket_branch_and_scratch_folder(self):
        text = read("skills/prototype/SKILL.md")
        self.assertIn("prototype/<ticket-id>", text)
        self.assertIn("`paths.scratch`", text)

    def test_review_runs_both_axes_and_security_on_risky_paths(self):
        text = read("skills/review/SKILL.md")
        for needle in ("harness:code-reviewer", "harness:verifier", "harness:security-reviewer",
                       "## Standards", "## Spec", "## Security", "ticket-state review <id>",
                       "auth, roles, input, APIs, webhooks, secrets, payments or sends",
                       "Do **not** merge or rerank"):
            self.assertIn(needle, text)

    def test_code_reviewer_carries_standards_and_keeps_its_proof_rules(self):
        text = read("agents/code-reviewer.md")
        for smell in ("Mysterious Name", "Duplicated Code", "Feature Envy", "Data Clumps",
                      "Primitive Obsession", "Repeated Switches", "Shotgun Surgery",
                      "Divergent Change", "Speculative Generality", "Message Chains", "Middle Man",
                      "Refused Bequest"):
            self.assertIn(smell, text)
        self.assertIn("A documented repo standard overrides the baseline", text)
        self.assertIn("over 80% sure", text)
        self.assertIn("missing auth or tenant checks", text)

    def test_verifier_is_the_spec_axis_and_worker_points_at_tdd(self):
        self.assertIn("**Spec** axis", read("agents/verifier.md"))
        self.assertIn("`harness:tdd`", read("agents/worker.md"))

    def test_implement_rules_for_a_spec(self):
        text = read("skills/implement/SKILL.md")
        for needle in ("ticket-state ready --parent <spec-id>", "isolation: \"worktree\"",
                       "**Workers make no git writes**", "At most **4** agents", "Never `git stash`",
                       "harness:review"):
            self.assertIn(needle, text)

    def test_spec_and_ticket_skills_use_the_kinds(self):
        self.assertIn("--kind spec", read("skills/to-spec/SKILL.md"))
        tickets = read("skills/to-tickets/SKILL.md")
        self.assertIn("--kind task --parent <spec-id>", tickets)
        self.assertIn("ticket-state depend", tickets)
        self.assertIn("--kind map", read("skills/wayfinder/SKILL.md"))

    def test_retro_saves_lessons_with_harness_learn_and_never_edits(self):
        text = read("skills/retro/SKILL.md")
        self.assertIn("harness-learn add", text)
        self.assertIn("You never edit anything", text)

    def test_wizard_never_runs_or_reads_secrets(self):
        self.assertIn("Never run it yourself", read("skills/wizard/SKILL.md"))


class ParallelAgentRules(unittest.TestCase):
    """#47/#37 and decision 12 (0.4.0: moved from the ticket's parallel-agents reference to the
    implement skill and the worker agent): at most 4 agents, workers make no git writes and run only
    targeted checks, nobody uses `git stash` (one stash list for every worktree), only the lead commits,
    and an approval is never relayed to a worker."""

    def test_implement_states_the_hard_rules(self):
        text = read("skills/implement/SKILL.md")
        for needle in ("At most **4** agents at a time", "**Workers make no git writes**",
                       "Only you, the lead, merge and commit", "Never `git stash`",
                       "never the full verify gate", "a relayed approval is not approval"):
            with self.subTest(needle=needle):
                self.assertIn(needle, text)

    def test_worker_makes_no_git_writes_and_runs_targeted_checks_only(self):
        worker = read("agents/worker.md")
        for needle in ("No git writes (add, commit, push, stash", "the lead commits your diff",
                       "never the full verify gate"):
            with self.subTest(needle=needle):
                self.assertIn(needle, worker)


@unittest.skipUnless(HAVE_UPSTREAM_SYNC, SOURCE_ONLY)
class UpstreamSync(unittest.TestCase):
    ROOT = REPO_ROOT

    def load(self):
        path = os.path.join(self.ROOT, "dev", "upstream-sync")
        loader = importlib.machinery.SourceFileLoader("upstream_sync", path)
        spec = importlib.util.spec_from_loader("upstream_sync", loader)
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)
        return mod

    def test_map_covers_every_adapted_skill_with_a_pinned_sha(self):
        import json
        with open(os.path.join(self.ROOT, "dev", "upstream-map.json"), encoding="utf-8") as fh:
            data = json.load(fh)
        self.assertEqual(data["pinned_sha"], "de544d8daf3a6da0c6e55fee8b0c136bef0b1b8e")
        # ticket: only its references/deliver.md PR body shape is adapted (upstream pr)
        self.assertEqual(sorted(data["skills"]), sorted(MODEL_SKILLS + USER_SKILLS + ["ticket"]))
        self.assertTrue(os.access(os.path.join(self.ROOT, "dev", "upstream-sync"), os.X_OK))

    def test_reports_changed_and_unchanged_skills_with_the_upstream_diff(self):
        import json
        import tempfile
        mod = self.load()
        compare = {"ahead_by": 2, "files": [
            {"filename": "skills/engineering/tdd/SKILL.md", "status": "modified",
             "patch": "@@ -1 +1 @@\n-old line\n+new line"},
            {"filename": "skills/engineering/implement-spec/SKILL.md", "status": "renamed",
             "previous_filename": "skills/engineering/implement-spec/OLD.md"},
            {"filename": "skills/engineering/triage/SKILL.md", "status": "modified", "patch": "@@ x"}]}
        with tempfile.TemporaryDirectory() as tmp:
            saved = os.path.join(tmp, "compare.json")
            with open(saved, "w", encoding="utf-8") as fh:
                json.dump(compare, fh)
            import contextlib
            import io
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = mod.main(["--from-json", saved])
            self.assertEqual(os.listdir(tmp), ["compare.json"])
        text = out.getvalue()
        self.assertEqual(code, 0)
        self.assertRegex(text, r"tdd +CHANGED upstream")
        self.assertRegex(text, r"implement +CHANGED upstream")
        self.assertRegex(text, r"review +unchanged")
        self.assertIn("-old line\n+new line", text)
        self.assertNotIn("triage", text)
        self.assertIn("2 of 19 skills changed upstream since the pin.", text)


class Slimmed040(unittest.TestCase):
    """0.4.0: setup, doctor and report are user-invoked only with short descriptions; four skills and
    the supervisor are gone and nothing live names them."""

    def frontmatter(self, name):
        text = read("skills/%s/SKILL.md" % name)
        return dict(line.split(": ", 1) for line in text.split("---")[1].strip().splitlines() if ": " in line)

    def test_user_invoked_skills(self):
        for name in ("setup", "doctor", "report"):
            with self.subTest(skill=name):
                fm = self.frontmatter(name)
                self.assertEqual(fm.get("disable-model-invocation"), "true")
                self.assertLessEqual(len(fm["description"].split()), 20)

    def test_setup_offers_glossary_and_decisions_through_a_proposal(self):
        text = read("skills/setup/SKILL.md")
        self.assertIn("paths.glossary", text)
        self.assertIn("paths.decisions", text)
        self.assertIn("harness-propose", text)
        self.assertIn("You never write the profile", text)

    def test_removed_skills_and_supervisor_are_gone(self):
        for rel in ("skills/cross-verify", "skills/ship-handoff", "skills/learn", "skills/docs-change",
                    "agents/supervisor.md", "lib/harness_lib/supervisor.py", "hooks/post-tool.py"):
            self.assertFalse(os.path.exists(os.path.join(PLUGIN, rel)), rel)

    def test_no_live_reference_to_removed_parts(self):
        rx = re.compile(r"cross-verify|ship-handoff|harness:learn|docs-change|supervisor|effect_check")
        skip = ("CHANGELOG.md", os.path.join("skills", "ticket"), "lessons")
        for base, dirs, files in os.walk(PLUGIN):
            rel_base = os.path.relpath(base, PLUGIN)
            if rel_base.split(os.sep)[0] in skip or rel_base.startswith(os.path.join("skills", "ticket")):
                dirs[:] = []
                continue
            for f in files:
                rel = os.path.normpath(os.path.join(rel_base, f))
                if rel in skip or not f.endswith((".md", ".py", ".json", ".sh")) and "." in f:
                    continue
                try:
                    text = read(rel)
                except (UnicodeDecodeError, OSError):
                    continue
                with self.subTest(file=rel):
                    self.assertIsNone(rx.search(text), rel)


class Sizes(unittest.TestCase):
    def test_skills_and_agents_within_budget(self):
        r = subprocess.run([sys.executable, os.path.join(PLUGIN, "bin", "harness-check"), "sizes",
                            PLUGIN, "--no-session"], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("0 over budget", r.stdout)


class RelayedApprovals(unittest.TestCase):
    """#61 part 2, decision 11: an approval relayed by the lead is not approval. Subagents report
    back and stop; the lead does an owner-gated action itself."""

    def test_agents_refuse_relayed_approval(self):
        for name in ("worker", "verifier", "code-reviewer"):
            with self.subTest(agent=name):
                self.assertIn("relayed approval is not approval", read("agents/%s.md" % name))

    def test_lead_never_delegates_an_owner_gated_action(self):
        self.assertIn("Never relay an approval", read("skills/ticket/SKILL.md"))


class UiReachability(unittest.TestCase):
    """#41: a new user-facing value must be reachable from the app's navigation; URL-only, data-only
    or log-only is a gap. The ticket offers it as a criterion (tickets.requiredCriteria) and the
    reviewer and verifier check it (harness:review carries it too; see the 0.4.0 integration notes)."""

    PHRASE = "reachable from the app's navigation"

    def test_contract_and_reviewers_check_it(self):
        for rel in ("skills/ticket/references/state.md", "agents/code-reviewer.md", "agents/verifier.md",
                    "skills/review/SKILL.md"):
            with self.subTest(file=rel):
                self.assertIn(self.PHRASE, read(rel))

    def test_required_criterion_offer(self):
        state = read("skills/ticket/references/state.md")
        self.assertIn('"id": "ui-reachable"', state)
        self.assertIn("n/a: no user-facing change", state)


class TicketStateAndVerifyNotes(unittest.TestCase):
    """#34: ticket state is outside verify's fingerprint; a project's own whole-tree hash gate
    must exclude it. #43: a stopped run may leave check containers. #55: the lead records
    fail-first and the verifier reads that line. P1 follow-up: validate --mine, reviewers, idStyle."""

    def test_fingerprint_note(self):
        text = read("skills/ticket/references/verification.md")
        self.assertIn("excludes `<paths.work>/**`", text)
        self.assertIn("`paths.decisions`", text)
        self.assertIn("whole-tree hash", text)
        self.assertIn("docker stop", text)
        self.assertIn("verify --fail-first --ticket <id>", text)

    def test_verifier_reads_the_fail_first_line(self):
        self.assertIn("FAIL-FIRST:", read("agents/verifier.md"))

    def test_state_reference_names_new_ticket_state_options(self):
        state = read("skills/ticket/references/state.md")
        for word in ("validate --mine", "tickets.reviewers", "tickets.idStyle"):
            self.assertIn(word, state)


class DeliverCleanup(unittest.TestCase):
    """Decision 15 and #35: after the merge the ticket's worktree goes (`harness-worktrees prune`);
    `--no-verify` only for a hook conflict harness-doctor reports."""

    def test_deliver(self):
        text = read("skills/ticket/references/deliver.md")
        self.assertIn("harness-worktrees prune", text)
        self.assertIn("`git commit --no-verify` is allowed in one case only", text)


class PluginLessons(unittest.TestCase):
    """Every shipped lesson is listed in lessons/INDEX.md and its id is its file name (#56 adds the
    timezone lesson)."""

    def test_every_lesson_is_indexed_with_its_own_id(self):
        index = read("lessons/INDEX.md")
        files = sorted(glob.glob(os.path.join(PLUGIN, "lessons", "L-*.md")))
        self.assertTrue(files)
        for path in files:
            stem = os.path.basename(path)[:-3]
            with self.subTest(lesson=stem):
                text = read_path(path)
                self.assertRegex(text, r"(?m)^id: %s$" % re.escape(stem))
                self.assertIn("](%s.md)" % stem, index)
                self.assertIn("**What happened.**", text)
                self.assertIn("**Do instead.**", text)

    def test_timezone_lesson(self):
        self.assertTrue(os.path.isfile(os.path.join(
            PLUGIN, "lessons", "L-pin-the-timezone-in-golden-tests-that-render-dates.md")))



class TestRunRule(unittest.TestCase):
    """No repeated test runs: the tests that cover the changed files run once on the old code (they
    must fail) and once after the fix; a passing test is not re-run unless a later change touches
    what it covers; a failure is re-run once after its fix; a flaky test is made deterministic,
    never retried; workers never run the full suite; the lead runs the final verify once. The full
    rule lives in verification.md; the other files state their part and link to it."""

    RULE = "references/verification.md#test-runs"

    def test_the_full_rule_lives_in_verification(self):
        text = read("skills/ticket/references/verification.md")
        self.assertIn("## Test runs", text)
        for phrase in ("once on the old code", "once after the fix", "a later change touches what it covers",
                       "re-run only that test once", "made deterministic, never retried",
                       "never run the full suite", "the final verify once", "{changed}"):
            self.assertIn(phrase, text)

    def test_the_router_links_the_verification_reference(self):
        self.assertIn("(references/verification.md)", read("skills/ticket/SKILL.md"))

    def test_agents_state_their_part(self):
        worker = read("agents/worker.md")
        self.assertIn("never the full suite", worker)
        self.assertIn("never retried", worker)
        verifier = read("agents/verifier.md")
        self.assertIn("once", verifier)
        self.assertIn("never retried", verifier)

    def test_agents_stop_their_watchers_before_handing_back(self):
        # 0.3.2: a leftover Monitor woke a finished agent three times
        for rel in ("agents/worker.md",):
            text = read(rel)
            self.assertIn("Monitors", text, rel)
            self.assertIn("run each test file once", text, rel)

    def test_the_contributor_guide_runs_targeted_tests(self):
        dev = read("docs/DEVELOPMENT.md")
        self.assertIn("Run only the test files that cover the files you changed", dev)
        self.assertNotIn("One command runs every test file", dev)


class Release040FixTests(unittest.TestCase):
    """0.4.0 review fixes: skill and doc texts that must match what the tools really do."""

    def all_skill_and_doc_texts(self):
        paths = glob.glob(os.path.join(PLUGIN, "skills", "**", "*.md"), recursive=True)
        paths += glob.glob(os.path.join(PLUGIN, "docs", "*.md")) + [os.path.join(PLUGIN, "README.md")]
        return [(p, read_path(p)) for p in sorted(paths)]

    def test_append_takes_one_line_so_no_text_tells_it_to_take_a_section(self):
        # ticket-state append refuses multi-line text ("must be one line")
        for path, text in self.all_skill_and_doc_texts():
            self.assertNotIn("<section text>", text, path)
            self.assertNotIn("one call per section", text, path)
            self.assertNotIn("one line per section", text, path)
        # a multi-line block goes in with one `append <id> <section> --file <path>` call (0.4.0 critic fix)
        for rel in ("skills/to-spec/SKILL.md", "skills/wayfinder/SKILL.md", "skills/ticket/references/state.md"):
            text = read(rel)
            self.assertNotIn("one append per line", text, rel)
            self.assertIn("plan --file <path>", text, rel)

    def test_to_tickets_reads_the_spec_back_with_show(self):
        self.assertIn("ticket-state show <id>", read("skills/to-tickets/SKILL.md"))

    def test_report_skill_names_no_removed_harvest_or_learn_step(self):
        text = read("skills/report/SKILL.md")
        self.assertNotIn("Harvest", text)
        self.assertNotIn("`learn` skill", text)

    def test_docs_link_only_to_files_that_ship_or_say_source_repo(self):
        for path, text in self.all_skill_and_doc_texts():
            if not path.endswith(".md") or os.sep + "skills" + os.sep in path:
                continue
            for target in re.findall(r"\]\(([^)#\s]+)(?:#[^)]*)?\)", text):
                if re.match(r"[a-z]+:", target):
                    continue
                self.assertTrue(os.path.exists(os.path.normpath(os.path.join(os.path.dirname(path), target))),
                                "%s: dead link %s" % (os.path.relpath(path, PLUGIN), target))
        self.assertNotIn("\nbin/harness-guardrails", read("docs/GUARDRAILS.md"))
        if HAVE_ADMIN_STATS_DOC:   # the public copy rewrites ADMIN.md and REPORTING.md without it
            self.assertIn("../../../dev/docs/ADMIN-STATS.md", read("docs/ADMIN.md"))
            self.assertIn("source repo", read("docs/REPORTING.md"))
            for line in read("README.md").splitlines():
                if "harness-stats-admin" in line:
                    self.assertIn("source repo", line)

    def test_health_row_and_schema_text_name_no_removed_command(self):
        readme = read("README.md")
        row = [l for l in readme.splitlines() if l.startswith("| HARNESS HEALTH")][0]
        self.assertNotIn("improve-harness", row)
        self.assertIn("/harness:report", row)
        with open(os.path.join(PLUGIN, "schemas", "harness-profile.schema.json"), encoding="utf-8") as fh:
            schema = fh.read()
        stale = [l for l in schema.splitlines() if "claimStaleHours" in l][0]
        self.assertNotIn("attention", stale)

    def test_panel_lists_no_removed_switch_or_command(self):
        panel = os.path.join(PLUGIN, "..", "harness-panel", "hooks")
        for name in ("register.tsx", "register.test.tsx"):
            text = read_path(os.path.join(panel, name))
            for gone in ("effect_check", "post_edit", "improve-harness"):
                self.assertNotIn(gone, text, name)
            self.assertNotRegex(text, r"'supervisor'", name)

    def test_scratch_files_use_the_session_scratchpad_mode_0600(self):
        for rel in ("skills/handoff/SKILL.md", "skills/architecture/SKILL.md"):
            text = read(rel)
            self.assertNotIn("/tmp", text, rel)
            self.assertIn("umask 077", text, rel)
            self.assertIn("scratchpad", text, rel)

    def test_prototype_branch_is_committed_by_the_lead_only(self):
        self.assertIn("only the lead commits", read("skills/prototype/SKILL.md"))

    def test_wizard_template_removes_its_temp_file_on_exit(self):
        text = read("skills/wizard/template.sh")
        self.assertRegex(text, r"trap [^\n]*EXIT INT TERM")

    def test_hitl_template_redacts_secret_values_and_the_skill_says_never_log_them(self):
        import tempfile
        tpl = os.path.join(PLUGIN, "skills", "diagnosing-bugs", "scripts", "hitl-loop.template.sh")
        self.assertEqual(subprocess.run(["bash", "-n", tpl]).returncode, 0)
        self.assertEqual(subprocess.run(["bash", "-n", os.path.join(PLUGIN, "skills", "wizard", "template.sh")]).returncode, 0)
        with tempfile.TemporaryDirectory() as d:
            copy = os.path.join(d, "t.sh")
            with open(copy, "w", encoding="utf-8") as fh:
                fh.write(read_path(tpl).replace("ERROR_MSG", "API_TOKEN").replace("ERRORED", "my_password"))
            out = subprocess.run(["bash", copy], input="\nfake-pass\nabc\n", capture_output=True,
                                 text=True, timeout=20).stdout
        self.assertIn("API_TOKEN=<redacted>", out)
        self.assertIn("my_password=<redacted>", out)
        self.assertNotIn("abc", out.split("--- Captured ---")[1])
        self.assertIn("never log secret values", read("skills/diagnosing-bugs/SKILL.md"))


if __name__ == "__main__":
    unittest.main()
