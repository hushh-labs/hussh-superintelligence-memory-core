# SPDX-License-Identifier: Apache-2.0
import pytest

from hussh_memory_core.memory import MemoryRefused
from hussh_memory_core.pchp import PuppyRelayEndpoint, PuppyRelayError, valid_capabilities
from hussh_memory_core.pchp.puppy_relay import canonical_frame_aad, pair_local_puppy_relay
from hussh_memory_core.runtime.agent_loop import PersonalIntelligenceNode
from hussh_memory_core.runtime.local_model import DeterministicCiDoubleModel


def node():
    return PersonalIntelligenceNode(owner_id="example", model=DeterministicCiDoubleModel())


def test_silent_requires_two_model_authorizations_and_no_owner_veto():
    msg = "My employer is Amberwind."
    n = node()
    for review in ({"review_mode": True}, {"confirm": lambda _: False}):
        assert n.process_memory_message(message=msg, **review).outcomes[0].pending_confirmation
    assert not n.wiki.list_pages()
    assert n.process_memory_message(message=msg).outcomes[0].committed
    assert n.process_memory_message(message="Forget my employer.").outcomes[0].pending_confirmation
    assert n.wiki.recall("Amberwind")
    assert n.process_memory_message(message="My salary is 100.").outcomes[0].pending_confirmation


def test_text_compilation_is_grounded_and_never_grants_delete():
    n = node()
    upload = dict(payload=b"My employer is Amberwind.", filename="note.md", media_type="text/markdown")
    assert n.compile_text_upload(**upload).outcomes[0].pending_confirmation
    result = n.compile_text_upload(**upload, confirm=lambda _: True)
    assert len(result.stage_telemetry) == 4 and result.outcomes[0].committed
    assert n.wiki.recall("Amberwind")
    result = n.compile_text_upload(payload="Forget my employer.", filename="a.txt", confirm=lambda _: True)
    assert result.outcomes[0].refusal == "PKM_DELETE_AUTHORITY_REQUIRED" and n.wiki.recall("Amberwind")
    with pytest.raises(MemoryRefused, match="TEXT_EXTRACTION_REQUIRED"):
        n.compile_text_upload(**{**upload, "media_type": "application/pdf"})


@pytest.mark.parametrize("name", ["identity.md", "style.md", "soul.md"])
def test_override_review_generation_and_immediate_refresh(name):
    n = node()
    def save(text):
        n.edit_core_override(name, text, confirm=lambda *_: True)

    save("before")
    assert n.fresh_core_tail() == {name: "before"}
    with pytest.raises(MemoryRefused, match="NOT_APPROVED"):
        n.edit_core_override(name, "bad", confirm=lambda *_: 1)
    for invalid in ["z" * 32001, "sk-" + "a" * 20]:
        with pytest.raises(MemoryRefused):
            save(invalid)
    def race(target, old, new):
        assert (target, old, new) == (name, "before", "stale")
        save("current")
        return True
    with pytest.raises(MemoryRefused, match="CONFLICT"):
        n.edit_core_override(name, "stale", confirm=race)
    assert n.fresh_core_tail() == {name: "current"}
    assert not n.wiki.list_pages() and not n.pkm.list_documents()


def test_flat_pod_fixture_and_rejection_without_counter_drift():
    # Synthetic UTF-8 fixture emitted by One a5822c7bee PuppyEnvelope.seal.
    args = ("उदाहरण", "dev", "session", 2, bytes(range(32)))
    sender, receiver = (PuppyRelayEndpoint(role, *args) for role in ("pod", "device"))
    body = {"text": "सुबह ☀️", "n": 1}
    frame = sender.seal_frame("ping", body)
    assert frame == {
        "type": "sealed", "v": 1, "dir": "p2d", "seq": 1, "innerType": "ping",
        "ciphertext": "bvTLhTSREiQsXjhXi4QW1WH6ZCBGiHZk17jjfKfQ1/LaMt7RyrQE0+FQ4S1OiiUJH2sPnbtPRWk5AEEnGLZ4QMYy",
    }
    with pytest.raises(PuppyRelayError):
        canonical_frame_aad(dict(v=1, ownerId="x", deviceId="d", sessionId="s", epoch=1,
                                 seq=1, dir="p2d", innerType="ping"))
    for patch in [{"v": True}, {"seq": True}, {"seq": 2}, {"dir": "d2p"}, {"innerType": "pong"},
                  {"ciphertext": "!"}, {"aad": {}}, {"ciphertext_b64": frame["ciphertext"]}]:
        with pytest.raises(PuppyRelayError):
            receiver.open_frame({**frame, **patch})
    assert receiver.open_frame(frame) == ("ping", body)


def test_device_deadline_and_capabilities(monkeypatch):
    assert valid_capabilities(None) is None
    assert valid_capabilities([]) == valid_capabilities(["INVALID"]) == ()
    assert valid_capabilities([" ok_1 ", "x" * 65] + ["a"] * 33) == ("ok_1",) + ("a",) * 30
    with pytest.raises(PuppyRelayError) as malformed:
        valid_capabilities("wrong")
    assert malformed.value.ws_close_code == 1008
    now = 0
    monkeypatch.setattr("hussh_memory_core.pchp.puppy_relay.time.monotonic", lambda: now)
    pod, device = pair_local_puppy_relay(owner_id="example")
    now = 179
    pod.open_frame(device.seal_frame("ping", {}))
    now = 358
    pod.seal_frame("ping", {})
    with pytest.raises(PuppyRelayError):
        pod.open_frame({})
    now = 359
    with pytest.raises(PuppyRelayError) as silent:
        pod.check_device_silence()
    assert silent.value.ws_close_code == 1001
