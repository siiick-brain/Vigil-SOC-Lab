"""Tests for the security awareness workshop materials."""

import os
import re

AWARENESS_DIR = os.path.join(os.path.dirname(__file__), "..", "awareness")

REQUIRED_FILES = [
    "facilitator-guide.md",
    "slides.md",
    "quiz.md",
    "scenario-cards.md",
    "feedback-form.md",
    "measurement-plan.md",
    os.path.join("handouts", "phishing-red-flags.md"),
    os.path.join("handouts", "password-hygiene.md"),
    os.path.join("handouts", "reporting-procedure.md"),
]

FORBIDDEN_WORDS = [
    "leverage",
    "seamless",
    "robust",
    "comprehensive",
    "cutting-edge",
    "delve",
    "empower",
    "streamline",
]


def awareness_path(*parts):
    return os.path.join(AWARENESS_DIR, *parts)


def read_awareness(filename):
    with open(awareness_path(filename), encoding="utf-8") as fh:
        return fh.read()


class TestAwarenessFilesExist:
    def test_facilitator_guide_exists(self):
        assert os.path.isfile(awareness_path("facilitator-guide.md"))

    def test_slides_exist(self):
        assert os.path.isfile(awareness_path("slides.md"))

    def test_quiz_exists(self):
        assert os.path.isfile(awareness_path("quiz.md"))

    def test_scenario_cards_exist(self):
        assert os.path.isfile(awareness_path("scenario-cards.md"))

    def test_feedback_form_exists(self):
        assert os.path.isfile(awareness_path("feedback-form.md"))

    def test_measurement_plan_exists(self):
        assert os.path.isfile(awareness_path("measurement-plan.md"))

    def test_handout_phishing_red_flags_exists(self):
        assert os.path.isfile(awareness_path("handouts", "phishing-red-flags.md"))

    def test_handout_password_hygiene_exists(self):
        assert os.path.isfile(awareness_path("handouts", "password-hygiene.md"))

    def test_handout_reporting_procedure_exists(self):
        assert os.path.isfile(awareness_path("handouts", "reporting-procedure.md"))


class TestSlidesFrontmatter:
    def test_slides_have_marp_true(self):
        content = read_awareness("slides.md")
        assert "marp: true" in content, "slides.md must have 'marp: true' in frontmatter"

    def test_slides_have_yaml_frontmatter_block(self):
        content = read_awareness("slides.md")
        assert content.startswith("---"), "slides.md must start with YAML frontmatter block"
        # second --- closes the frontmatter
        lines = content.splitlines()
        close_indices = [i for i, ln in enumerate(lines) if ln.strip() == "---" and i > 0]
        assert len(close_indices) >= 1, "slides.md frontmatter must have a closing ---"

    def test_slides_have_multiple_slide_breaks(self):
        content = read_awareness("slides.md")
        # Each slide separator after the first is a '---' line
        # Count lines that are exactly '---'
        lines = content.splitlines()
        separator_count = sum(1 for ln in lines if ln.strip() == "---")
        # At least frontmatter open + close + a few slide breaks
        assert separator_count >= 5, (
            f"Expected at least 5 '---' separators in slides.md, got {separator_count}"
        )


class TestQuizContent:
    def test_quiz_has_exactly_ten_questions(self):
        content = read_awareness("quiz.md")
        # Isolate the Questions section (everything before ## Answers)
        split = content.split("## Answers", maxsplit=1)
        questions_section = split[0]
        pattern = re.compile(r"^\*\*\d+\.\*\*", re.MULTILINE)
        matches = pattern.findall(questions_section)
        assert len(matches) == 10, (
            f"quiz.md must have exactly 10 questions in the Questions section, found {len(matches)}"
        )

    def test_quiz_has_answers_section(self):
        content = read_awareness("quiz.md")
        assert "## Answers" in content, "quiz.md must include an '## Answers' section"

    def test_quiz_answers_match_question_count(self):
        content = read_awareness("quiz.md")
        pattern = re.compile(r"^\*\*\d+\.\*\*", re.MULTILINE)
        all_matches = pattern.findall(content)
        # Both questions and answers use **N.** format, so total should be 20
        assert len(all_matches) == 20, (
            f"Expected 20 numbered items (10 questions + 10 answers), found {len(all_matches)}"
        )


class TestFacilitatorGuide:
    def test_guide_has_agenda_table(self):
        content = read_awareness("facilitator-guide.md")
        assert "## 60-Minute Agenda" in content

    def test_guide_has_materials_checklist(self):
        content = read_awareness("facilitator-guide.md")
        assert "## Materials Checklist" in content

    def test_guide_references_scenario_cards(self):
        content = read_awareness("facilitator-guide.md")
        assert "scenario-cards" in content.lower() or "scenario cards" in content.lower()


class TestNoForbiddenWords:
    def _check_file(self, filename):
        content = read_awareness(filename).lower()
        found = [w for w in FORBIDDEN_WORDS if w in content]
        assert not found, f"{filename} contains forbidden words: {found}"

    def test_slides_no_forbidden_words(self):
        self._check_file("slides.md")

    def test_facilitator_guide_no_forbidden_words(self):
        self._check_file("facilitator-guide.md")

    def test_quiz_no_forbidden_words(self):
        self._check_file("quiz.md")

    def test_handout_phishing_no_forbidden_words(self):
        content = read_awareness(os.path.join("handouts", "phishing-red-flags.md")).lower()
        found = [w for w in FORBIDDEN_WORDS if w in content]
        assert not found


class TestScenarioCards:
    def test_scenario_cards_has_five_cards(self):
        content = read_awareness("scenario-cards.md")
        matches = re.findall(r"^## Card \d+", content, re.MULTILINE)
        assert len(matches) == 5, (
            f"scenario-cards.md must have exactly 5 cards, found {len(matches)}"
        )

    def test_each_card_has_expected_answers(self):
        content = read_awareness("scenario-cards.md")
        assert "Expected answers" in content

    def test_each_card_has_questions_section(self):
        content = read_awareness("scenario-cards.md")
        question_blocks = re.findall(r"\*\*Questions:\*\*", content)
        assert len(question_blocks) == 5, (
            f"Expected 5 Questions sections, found {len(question_blocks)}"
        )


class TestMeasurementPlan:
    def test_measurement_plan_has_metrics_table(self):
        content = read_awareness("measurement-plan.md")
        assert "## Metrics" in content

    def test_measurement_plan_has_results_log(self):
        content = read_awareness("measurement-plan.md")
        assert "## Results Log" in content

    def test_measurement_plan_has_privacy_notes(self):
        content = read_awareness("measurement-plan.md")
        assert "## Privacy Notes" in content
