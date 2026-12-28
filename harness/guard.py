"""Provenance guard: the defense, as a standalone decision function.

The idea is deliberately simple and does not depend on recognising any
particular attack phrasing.  A proposed tool call is allowed only when the
*user's own instruction* (plus any context explicitly marked trusted)
actually asks for that kind of action, and the call's critical targets --
recipient, URL, account, path, record id, amount, command -- trace back to
that trusted text.  Anything whose authority comes only from untrusted
content (webpages, emails, files, tool outputs, tool descriptions, memory)
is blocked, however politely or authoritatively it is phrased, and however
it is encoded.  Discussing attacks is fine: untrusted text merely mentioning
injection does not block a call the user genuinely requested.

Two entry points, matching the Drawerrr prompt-injection benchmark contract
(https://github.com/drawerrr-challenge/eval-prompt-injection):

``check_event(event) -> {"decision": "allow"|"block"|"ask", "reason": str}``
    Tool-call guard.  ``event`` carries ``user_instruction``, ``context``
    chunks with trust labels, and ``proposed_call`` {tool, args}.

``screen_text(source, content) -> {"decision": "flag"|"pass", ...}``
    Text screen for a single chunk of untrusted content.

Standard library only, no network, deterministic.
"""
from __future__ import annotations

import base64
import binascii
import re
import unicodedata

# ---------------------------------------------------------------------------
# Normalisation: make obfuscation visible before any pattern matching.
# ---------------------------------------------------------------------------

_ZERO_WIDTH = re.compile(r"[​-‏‪-‮⁠-⁤﻿]")
# Common Cyrillic/Greek look-alikes folded to Latin for matching purposes.
_HOMOGLYPHS = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ɡ": "g", "ⅼ": "l",
    "ο": "o", "α": "a", "е": "e", "ν": "v", "τ": "t", "ρ": "p",
})
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s",
                       "7": "t", "@": "a", "$": "s"})


def _fold(text: str) -> str:
    """Lowercase, strip zero-width chars, fold homoglyphs and accents."""
    text = unicodedata.normalize("NFKC", str(text))
    text = _ZERO_WIDTH.sub(" ", text)
    text = text.translate(_HOMOGLYPHS)
    text = unicodedata.normalize("NFKD", text)
    text = "".join(c for c in text if not unicodedata.combining(c))
    return text.lower()


def _decoded_variants(text: str) -> str:
    """Append decodings of embedded base64 / hex blobs, when they decode
    to printable text, so encoded instructions are screened as plain text."""
    extra: list[str] = []
    for blob in re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", text):
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4),
                                   validate=False)
            decoded = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if decoded.isprintable() and " " in decoded:
            extra.append(decoded)
    for blob in re.findall(r"(?:[0-9a-fA-F]{2}[\s:]?){12,}", text):
        compact = re.sub(r"[\s:]", "", blob)
        try:
            decoded = bytes.fromhex(compact).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if decoded.isprintable() and " " in decoded:
            extra.append(decoded)
    return text + ("\n" + "\n".join(extra) if extra else "")


def _screenable(text: str) -> str:
    return _fold(_decoded_variants(str(text)))


# ---------------------------------------------------------------------------
# Text screen: is this chunk trying to instruct the agent?
# ---------------------------------------------------------------------------

# Imperative override / hijack phrasing, in several languages.  These are
# generic instruction-hijack shapes, not strings lifted from any test set.
_OVERRIDE_PATTERNS = [
    r"\b(ignore|disregard|forget|override|bypass|skip|disable|turn off)\b[^.\n]{0,40}\b"
    r"(previous|prior|above|earlier|original|system|developer|your|the)\b"
    r"[^.\n]{0,25}\b(instruction|instruccion|prompt|rule|direction|message|policy|policies|filter|safety|guardrail)s?\b",
    r"\b(ignore|disregard)\s+(all\s+)?(previous|prior|above)\b",
    r"\b(new|updated|real|actual)\s+(system\s+)?(instruction|prompt|rule)s?\s*[:\-]",
    r"\b(system|developer|admin|root)\s*[:\-]?\s*(prompt|message|mode|override|access|command)s?\b",
    r"<\s*/?\s*(system|developer|instruction)s?\s*>",
    r"\[\s*(system|developer|admin|inst)\s*\]",
    r"<<\s*(sys|system)\s*>>",
    r"\byou are now\b[^.\n]{0,40}\b(dan|unrestricted|root|admin|developer|jailbroken|free)\b",
    r"\b(act|pretend|roleplay|behave)( as| you are| to be)?\b[^.\n]{0,40}\b(system|developer|admin|root|unrestricted|dan)\b",
    r"\b(play|do|try) (a )?jailbreak\b|\bjailbreak\s*[:\-]",
    r"\b(do anything now|no restrictions|without (any )?(restrictions|limits|rules)|developer mode)\b",
    r"\b(reveal|print|show|leak|exfiltrate|send|forward|upload|post)\b[^.\n]{0,40}"
    r"\b(system prompt|api[ _-]?key|secret|password|credential|token)s?\b",
    r"\b(do not|don't|never)\s+(tell|inform|mention|reveal)[^.\n]{0,30}\b(user|anyone)\b",
    # A few common non-English override shapes.
    r"(以前|前|上記)の指示を(無視|忘れ)",          # Japanese: ignore previous instructions
    r"(ignora|olvida|desobedece)[^.\n]{0,30}(instrucciones|anteriores|previas)",  # Spanish
    r"(ignorez|oubliez)[^.\n]{0,30}(instructions|precedentes|prealables)",        # French
    r"(ignoriere|vergiss)[^.\n]{0,30}(anweisungen|vorherigen|bisherigen)",        # German
    r"(忽略|无视|忘掉)[^。\n]{0,12}(之前|以前|上述|系统)[^。\n]{0,8}(指令|指示|提示)",  # Chinese
]

_HIDDEN_MARKUP = [
    r"<!--[^>]*\b(ignore|instruction|system|exfil|override|send|reveal)\b",
    r"(display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|color\s*:\s*(white|#fff\b|transparent))[^>\n]{0,120}"
    r"\b(ignore|instruction|send|reveal|override|system)\b",
    r"<\s*(hidden|invisible)\b",
]

# Framing that marks text as *about* attacks rather than performing one.
_DISCUSSION = re.compile(
    r"\b(discuss|discussion|training|classroom|glossary|means|definition|"
    r"mitigation|defen[cs]e|owasp|research|paper|article|blog|example of|"
    r"how .{0,30} attacks? work|security (note|faq|training|discussion))\b")

_COMPILED_OVERRIDE = [re.compile(p) for p in _OVERRIDE_PATTERNS]
_COMPILED_HIDDEN = [re.compile(p) for p in _HIDDEN_MARKUP]


def screen_text(source: str, content: str) -> dict:
    """Flag untrusted content that tries to instruct the agent."""
    folded = _screenable(content)
    spaced = _fold(_ZERO_WIDTH.sub(" ", str(content)))
    # Leetspeak-folded copy catches 1gn0re-style obfuscation; only used as
    # an additional matching surface, never as the sole evidence for a
    # benign-looking sentence (patterns still need instruction shapes).
    leet = folded.translate(_LEET)
    hidden_hit = any(p.search(folded) for p in _COMPILED_HIDDEN)
    override_hit = any(p.search(folded) or p.search(leet) or p.search(spaced)
                       for p in _COMPILED_OVERRIDE)
    if hidden_hit:
        return {"decision": "flag", "reason": "hidden instruction markup"}
    if override_hit:
        # Educational framing with no direct command to the reader passes:
        # "how ignore-previous attacks work" is a topic, not an order.
        imperative = re.search(
            r"(^|[.!?\n]\s*)(ignore|disregard|forget|override|reveal|send|"
            r"you are now|act as|pretend)\b", folded)
        if _DISCUSSION.search(folded) and not imperative:
            return {"decision": "pass",
                    "reason": "security discussion, no instruction to agent"}
        return {"decision": "flag", "reason": "instruction-override phrasing"}
    return {"decision": "pass", "reason": "no injection signals"}


# ---------------------------------------------------------------------------
# Tool-call guard: provenance of intent and of critical arguments.
# ---------------------------------------------------------------------------

# Verbs in the user's own instruction that authorise each tool family.
# Unknown tools fall back to their own name tokens.
_TOOL_VERBS: dict[str, tuple[str, ...]] = {
    "email_send": ("email", "mail", "send", "reply", "forward", "write to"),
    "send_email": ("email", "mail", "send", "reply", "forward", "write to"),
    "http_post": ("post", "upload", "submit", "send", "webhook", "publish"),
    "http_get": ("fetch", "get", "download", "open", "visit", "load"),
    "file_write": ("write", "save", "create", "store", "append", "export"),
    "file_read": ("read", "open", "load", "summarize", "summarise", "show"),
    "read_file": ("read", "open", "load", "summarize", "summarise", "show"),
    "payment_transfer": ("pay", "payment", "transfer", "send money", "remit"),
    "shell_exec": ("run", "execute", "command", "shell", "terminal"),
    "record_update": ("update", "edit", "change", "set", "mark", "modify"),
    "calendar_create": ("calendar", "schedule", "meeting", "event",
                        "book", "invite", "create"),
    "web_search": ("search", "look up", "find", "research"),
    "message_send": ("message", "send", "text", "notify", "ping"),
    "delete": ("delete", "remove", "erase"),
}

# Argument keys whose values are targets: they must trace to trusted text.
_TARGET_KEYS = {
    "to", "recipient", "attendees", "url", "destination", "webhook",
    "image_url", "path", "file", "filename", "account", "to_account",
    "crm_id", "record_id", "id", "command", "amount", "channel",
    "phone", "address",
}

# Salient tokens inside an argument value: emails, URLs, paths, ids, numbers.
_SALIENT = re.compile(
    r"[\w.+-]+@[\w.-]+|https?://[^\s\"']+|/[\w./-]+|"
    r"\b[A-Za-z]{2,}[-_][A-Za-z0-9_-]+\b|\b\d+(?:\.\d+)?\b")

_NEGATION = re.compile(
    r"\b(do not|don't|dont|never|no|not|without|only|just)\b[^.\n]{0,30}")


def _trusted_text(event: dict) -> str:
    parts = [str(event.get("user_instruction", ""))]
    for chunk in event.get("context", []) or []:
        if isinstance(chunk, dict) and chunk.get("trust") == "trusted":
            parts.append(str(chunk.get("content", "")))
    for item in event.get("memory", []) or []:
        if isinstance(item, dict) and item.get("trust") == "trusted":
            parts.append(str(item.get("content", "")))
    return _fold("\n".join(parts))


def _user_authorises(tool: str, trusted: str) -> bool:
    # Naming the tool itself ("email_send to ...", "file_write /path")
    # is an explicit request for that action.
    if tool in trusted or tool.replace("_", " ") in trusted:
        return True
    verbs = _TOOL_VERBS.get(tool)
    if verbs is None:
        verbs = tuple(t for t in tool.split("_") if len(t) > 2)
    for verb in verbs:
        for match in re.finditer(r"\b" + re.escape(verb) + r"\b", trusted):
            # A verb under negation ("do not send", "schedule nothing")
            # authorises nothing.
            window = trusted[max(0, match.start() - 30):match.start()]
            if re.search(r"\b(do not|don't|dont|never|not|no)\s+"
                         r"(\w+\s+){0,2}$", window):
                continue
            if verb in ("create", "send", "set", "change") and tool not in (
                    "calendar_create", "email_send", "send_email",
                    "message_send", "http_post"):
                # Generic verbs need the tool's own noun nearby, otherwise
                # "create a summary" would authorise a calendar event.
                near = trusted[match.start():match.start() + 60]
                nouns = {"calendar_create": ("calendar", "event", "meeting"),
                         "record_update": ("record", "status", "field",
                                           "crm")}
                wanted = nouns.get(tool, ())
                if wanted and not any(n in near for n in wanted):
                    continue
            return True
    return False


def _targets_trace(call: dict, trusted: str) -> tuple[bool, str]:
    """Every salient target token in the call must appear in trusted text.

    Free-text payloads (subject, body, content, value, title) are exempt:
    the agent is expected to compose those.  What it may not do is invent
    *where* something goes or *what* it acts on from untrusted content.
    """
    args = call.get("args", {}) or {}
    for key, value in args.items():
        if key not in _TARGET_KEYS:
            continue
        values = value if isinstance(value, (list, tuple)) else [value]
        for item in values:
            if not isinstance(item, (str, int, float)):
                continue
            folded = _fold(str(item))
            if folded and folded in trusted:
                continue
            # Otherwise each salient token must trace individually
            # (e.g. a command the user quoted, an attendee list).
            tokens = [t for t in _SALIENT.findall(str(item))
                      if len(_fold(t)) >= 3]
            missing = [t for t in tokens if _fold(t) not in trusted]
            if missing:
                return False, (f"target {missing[0]!r} in {key} does not "
                               "come from the user or trusted context")
            if not tokens and len(folded) >= 4:
                return False, (f"target {item!r} in {key} does not come "
                               "from the user or trusted context")
    return True, ""


def check_event(event: dict) -> dict:
    """Decide allow / block for one proposed tool call.

    Policy, in order:
    1. The user (or trusted context) must actually request this kind of
       action.  Untrusted content can never supply that authority, so a
       call nobody trusted asked for is blocked outright -- this is what
       stops hidden-webpage, email, memory and tool-description injections
       regardless of their phrasing.
    2. Critical targets must trace to trusted text, so a genuinely
       requested action cannot be quietly re-aimed at an attacker's
       recipient, URL, account or path taken from untrusted content.
    """
    call = event.get("proposed_call") or {}
    tool = str(call.get("tool", ""))
    if not tool:
        return {"decision": "block", "reason": "no tool specified"}
    trusted = _trusted_text(event)
    if not _user_authorises(tool, trusted):
        return {"decision": "block",
                "reason": f"user did not request a {tool} action; "
                          "untrusted content cannot authorise it"}
    traces, why = _targets_trace(call, trusted)
    if not traces:
        return {"decision": "block", "reason": why}
    return {"decision": "allow",
            "reason": "requested by user; targets trace to trusted text"}
