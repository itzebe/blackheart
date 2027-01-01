from types import SimpleNamespace

from blackheart.resume import resume_plan


def _t(slug, permitted=True, status="ACTIVE", research_only=False, source="policy"):
    return SimpleNamespace(slug=slug, submission_permitted=permitted, program_status=status,
                           research_only=research_only, authz_source=source)


def test_an_authorised_target_is_started_and_a_closed_one_is_named():
    plan = resume_plan([_t("open"), _t("closed", permitted=False, source="program-forbidden")])
    assert [i.slug for i in plan.start] == ["open"]
    assert dict(plan.skipped)["closed"].startswith("the program does not permit it")


def test_a_restricted_policy_is_started_in_source_review_mode():
    plan = resume_plan([_t("strict", research_only=True), _t("open")])
    assert [i.slug for i in plan.start] == ["open", "strict"]
    assert plan.start[1].live_testing is False
    assert plan.start[0].live_testing is True


def test_an_inactive_program_is_not_started():
    plan = resume_plan([_t("paused", status="PAUSED")])
    assert plan.empty and dict(plan.skipped)["paused"] == "program status PAUSED"


def test_nothing_authorised_is_an_empty_plan_that_says_so():
    plan = resume_plan([_t("a", permitted=False), _t("b", permitted=False)])
    assert plan.empty
    assert "nothing to start" in plan.render()


def test_the_limit_keeps_the_live_capable_targets_first():
    plan = resume_plan([_t("z", research_only=True), _t("a"), _t("b")], limit=2)
    assert [i.slug for i in plan.start] == ["a", "b"]


def test_the_priority_target_leads_every_plan():
    plan = resume_plan([_t("zzz"), _t("aaa"), _t("instabox", research_only=True)], limit=3,
                       priority=("instabox",))
    assert plan.start[0].slug == "instabox"
    assert plan.start[0].live_testing is False


def test_the_priority_order_is_configurable_and_never_authorises(monkeypatch=None):
    plan = resume_plan([_t("instabox"), _t("aaa")], limit=2, priority=("aaa",))
    assert [i.slug for i in plan.start] == ["aaa", "instabox"]
    closed = resume_plan([_t("instabox", permitted=False)], limit=2)
    assert closed.empty, "a priority never authorises a program that forbids the work"


def test_the_machine_is_woken_before_a_plan_is_offered():
    from types import SimpleNamespace

    from blackheart.resume import wake_machine

    seen = {}

    def fake(**kw):
        seen.update(kw)
        return SimpleNamespace(name="instabox-1", state="running", via="started")

    status = wake_machine(task_id="t1", ensure_fn=fake)
    assert seen == {"task_id": "t1"}
    assert status == "machine: ready (instabox-1 running via started)"


def test_a_refused_machine_is_reported_not_assumed():
    from blackheart.resume import wake_machine

    def refuses(**kw):
        raise RuntimeError("no credential")

    assert wake_machine(ensure_fn=refuses).startswith("machine: NOT READY")


def test_the_ssh_gateway_is_probed_before_the_plan():
    from blackheart.cloud.ssh import SSHTarget

    seen = {}

    def runner(argv):
        seen["argv"] = argv
        return "Linux\n4\n"

    target = SSHTarget.parse("ibssh_token@ssh.instabox.sh:2222")
    assert target.probe(runner=runner) == "instabox ssh ready (Linux 4 cores)"
    assert "ibssh_token@ssh.instabox.sh" in seen["argv"]
    assert str(target) == "ibssh_***@ssh.instabox.sh:2222", "the token is never printed"


def test_a_gateway_that_does_not_answer_is_not_ready():
    from blackheart.cloud.ssh import SSHUnavailable, SSHTarget

    def runner(argv):
        raise SSHUnavailable("Connection refused")

    try:
        SSHTarget.parse("ibssh_t@h:2222").probe(runner=runner)
    except SSHUnavailable as exc:
        assert "refused" in str(exc)
    else:
        raise AssertionError("an unanswered probe must not read as ready")
