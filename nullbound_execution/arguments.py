"""Parse optional CLI arguments without invoking a shell or losing provenance."""

from dataclasses import replace
from pathlib import Path
import shlex

from .models import CommandSpec, ExecutionError, RunRequest


MANAGED_FLAGS = {
    "subfinder": "-d -domain -dL -list -o -output -oD -output-dir -json -oJ",
    "dnsx": "-l -list -d -domain -o -output -json -j",
    "httpx": "-u -target -l -list -o -output -json -j -csv",
    "nmap": "-iL -iR -oN -oX -oS -oG -oA --resume",
    "gau": "--o --json",
    "tlsx": "-u -host -l -list -o -output -json -j",
    "ffuf": "-u -request -o -of -od -config",
    "nuclei": "-u -target -l -list -o -output -j -jsonl -jle -jsonl-export -je -json-export -config",
    "sqlmap": "-u --url -l -m -r -g --output-dir --proxy --proxy-file --ignore-proxy",
    "brutepyweb": "-u --url",
}
PROXY_FLAGS = {"-proxy", "--proxy", "-x", "-purl", "-proxy-url", "--proxy-file"}


def parse_additional_arguments(text: str) -> tuple[str, ...]:
    # Quotes group values; literal backslashes also work for Windows wordlist paths.
    lexer = shlex.shlex(text, posix=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    lexer.escape = ""
    try:
        arguments = tuple(lexer)
    except ValueError as error:
        raise ExecutionError(f"additional arguments: {error}") from error
    if any(any(ord(character) < 32 for character in argument) for argument in arguments):
        raise ExecutionError("additional arguments cannot contain control characters")
    return arguments


def option_flags(request: RunRequest) -> dict[str, str]:
    flags = {field.argument: field.id for field in request.module.config_fields}
    if request.module.adapter == "brutepyweb":
        flags.update({"--username": "identity", "--password-file": "password_file", "-t": "threads"})
    return flags


def overrides(request: RunRequest) -> dict[str, str]:
    flags = option_flags(request)
    values = {}
    index = 0
    while index < len(request.additional_arguments):
        argument = request.additional_arguments[index]
        flag, separator, value = argument.partition("=")
        if flag in flags:
            if not separator:
                index += 1
                if index == len(request.additional_arguments):
                    raise ExecutionError(f"additional argument {flag} requires a value")
                value = request.additional_arguments[index]
            values[flags[flag]] = value
        index += 1
    return values


def prepare_request(request: RunRequest) -> RunRequest:
    # Profile options need the same validation and evidence metadata as manual options.
    template = list(request.profile.arguments)
    profile_options = []
    remaining = []
    flags = option_flags(request)
    index = 0
    while index < len(template):
        argument = template[index]
        flag, separator, _ = argument.partition("=")
        if flag in flags:
            profile_options.append(argument)
            if not separator:
                index += 1
                if index == len(template):
                    raise ExecutionError(f"profile argument {flag} requires a value")
                profile_options.append(template[index])
        else:
            remaining.append(argument)
        index += 1
    if request.module.adapter == "brutepyweb":
        if remaining.count("{target}") != 1 or any(token in remaining for token in ("{targets}", "{target_file}")):
            raise ExecutionError("Brutepyweb profiles require a single {target} placeholder")
        profile_options.extend(argument for argument in remaining if argument != "{target}")
        remaining = ["{target}"]
    if profile_options:
        request = replace(request, profile=replace(request.profile, arguments=tuple(remaining)),
                          additional_arguments=(*profile_options, *request.additional_arguments))
    if not request.additional_arguments:
        return request
    managed = set(MANAGED_FLAGS.get(request.module.adapter, "").split())
    # -x is ffuf's proxy flag, but may have a different meaning in other tools.
    proxy_flags = PROXY_FLAGS - {"-x"}
    if request.module.adapter == "ffuf":
        proxy_flags.add("-x")
    managed_names = {item.lstrip("-") for item in managed | proxy_flags}
    for argument in request.additional_arguments:
        if any(ord(character) < 32 for character in argument):
            raise ExecutionError("additional arguments cannot contain control characters")
        flag = argument.split("=", 1)[0]
        if flag == "--" or (flag.startswith("-") and flag.lstrip("-") in managed_names):
            raise ExecutionError(f"{flag} is managed by NullBound; use Targets, profiles, or Proxy settings")
        if request.module.adapter == "nmap" and any(
            flag.startswith(prefix) for prefix in ("-oN", "-oX", "-oS", "-oG", "-oA", "-iL", "-iR")
        ):
            raise ExecutionError(f"{flag} is managed by NullBound")
    values = dict(request.options)
    changed = overrides(request)
    for field in ("wordlist", "password_file"):
        if changed.get(field):
            changed[field] = str(Path(changed[field]).expanduser().resolve())
    values.update(changed)
    flags = option_flags(request)
    arguments = list(request.additional_arguments)
    index = 0
    while index < len(arguments):
        flag, separator, value = arguments[index].partition("=")
        if flag in flags:
            field = flags[flag]
            if request.module.adapter == "brutepyweb" and flag == "--identity":
                flag = "--username"
                arguments[index] = flag + ("=" + value if separator else "")
            if field in {"wordlist", "password_file"}:
                if separator:
                    arguments[index] = flag + "=" + str(Path(value).expanduser().resolve())
                else:
                    index += 1
                    arguments[index] = str(Path(arguments[index]).expanduser().resolve())
        index += 1
    return replace(request, options=tuple(values.items()), additional_arguments=tuple(arguments))


def append_additional_arguments(request: RunRequest, command: CommandSpec) -> CommandSpec:
    if not request.additional_arguments:
        return command
    changed = overrides(request)
    flags = {flag for flag, field in option_flags(request).items() if field in changed}
    # The adapter validates effective values first; the typed flags then appear once,
    # at the very end rather than duplicated among generated configuration flags.
    arguments = []
    index = 0
    while index < len(command.arguments):
        flag, separator, _ = command.arguments[index].partition("=")
        if flag in flags:
            index += 1 if separator else 2
        else:
            arguments.append(command.arguments[index])
            index += 1
    return replace(command, arguments=(*arguments, *request.additional_arguments))
