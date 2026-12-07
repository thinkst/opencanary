import os
import sys
import json
import itertools
import math
import string
import re
from os.path import expanduser
from importlib.resources import files
from pathlib import Path

SAMPLE_SETTINGS = str(files("opencanary").joinpath("data", "settings.json"))
SETTINGS = "opencanary.conf"


def expand_vars(var):
    """Recursively replace environment variables in a dictionary, list or string with their respective values."""
    if isinstance(var, dict):
        for key, value in var.items():
            var[key] = expand_vars(value)
        return var
    if isinstance(var, (list, set, tuple)):
        return [expand_vars(v) for v in var]
    if isinstance(var, (str, bytes)):
        return os.path.expandvars(var)
    return var


def is_docker():
    cgroup = Path("/proc/self/cgroup")
    return (
        Path("/.dockerenv").is_file()
        or cgroup.is_file()
        and "docker" in cgroup.read_text()
    )


SERVICE_REGEXES = {
    "ssh.version": r"(SSH-(2.0|1.5|1.99|1.0)-([!-,\-./0-~]+(:?$|\s))(?:[ -~]*)){1,253}$",
}

INTEGER_RANGES = {
    "redis.max_arg_length": (0, None),
    "redis.max_bulk_string_length": (1, None),
    "redis.max_connections": (0, None),
}

NUMBER_RANGES = {
    "redis.timeout": (0, None),
}


TCP_LIMIT_SETTING = re.compile(
    r"(?:mongodb|mssql|mysql|rdp|vnc|tcpbanner_[1-9][0-9]*)"
    r"\.(max_connections|idle_timeout|max_duration)"
)


def parse_positive_number(key, value, *, integer=False, allow_zero=False):
    try:
        number = float(value)
        if (
            isinstance(value, bool)
            or not math.isfinite(number)
            or number < 0
            or (number == 0 and not allow_zero)
        ):
            raise ValueError()
        if integer and number != int(number):
            raise ValueError()
    except (TypeError, ValueError, OverflowError):
        requirement = "non-negative" if allow_zero else "positive"
        raise ConfigException(key, "Must be a finite %s number" % requirement)
    return int(number) if integer else number


class Config:
    def __init__(self, configfile=SETTINGS):
        self.__config = None
        self.__configfile = configfile

        files = [
            "/etc/opencanaryd/%s" % configfile,
            "%s/.%s" % (expanduser("~"), configfile),
            configfile,
        ]
        print(
            "** We hope you enjoy using OpenCanary. For more open source Canary goodness, head over to canarytokens.org. **"
        )
        for fname in files:
            try:
                with open(fname, "r") as f:
                    print("[-] Using config file: %s" % fname)
                    self.__config = json.load(f)
                    self.__config = expand_vars(self.__config)
                if fname is configfile:
                    print(
                        "[-] Warning, making use of the configuration file in the immediate directory is not recommended! Suggested locations: %s"
                        % ", ".join(files[:2])
                    )
                return
            except IOError as e:
                print("[-] Failed to open %s for reading (%s)" % (fname, e))
            except ValueError as e:
                print("[-] Failed to decode json from %s (%s)" % (fname, e))
            except Exception as e:
                print("[-] An error occurred loading %s (%s)" % (fname, e))
        if self.__config is None:
            print(
                'No config file found. Please create one with "opencanaryd --copyconfig"'
            )
            sys.exit(1)

    def moduleEnabled(self, module_name):
        k = "%s.enabled" % module_name.lower()
        if k in self.__config:
            return bool(self.__config[k])
        return False

    def getVal(self, key, default=None):
        # throw exception to caller
        try:
            return self.__config[key]
        except KeyError as e:
            if default is not None:
                return default
            raise e

    def checkValues(self):  # noqa: C901
        """Set all the valid values in params and return a list of errors for invalid"""
        params = self.__config
        # test options indpenedently for validity
        errors = []
        for key, value in params.items():
            try:
                self.is_valid(key, value)
            except ConfigException as e:
                errors.append(e)

        # Test that no ports overlap
        ports = {k: int(v) for k, v in params.items() if k.endswith(".port")}
        ports = [(port, setting) for setting, port in ports.items()]
        ports.sort()

        for port, settings in itertools.groupby(ports, lambda x: x[0]):
            settings = list(settings)
            if len(settings) > 1:
                services = ", ".join([s[1].split(".")[0] for s in settings])
                errmsg = "More than one service uses this port (%s)" % services
                for port, setting in settings:
                    errors.append(ConfigException(setting, errmsg))

        return errors

    def is_valid(self, key, val):  # noqa: C901
        """
        Test an the validity of an individual setting
        Raise config error message on failure.
        TODO: delegate module tests to appropriate module
        """

        limit_setting = TCP_LIMIT_SETTING.fullmatch(key)
        if limit_setting:
            option = limit_setting[1]
            parse_positive_number(
                key,
                val,
                integer=option == "max_connections",
                allow_zero=option == "max_duration",
            )

        if key == "mongodb.max_buffer_size":
            parse_positive_number(key, val, integer=True)

        if key.endswith(".enabled"):
            if not ((val is True) or (val is False)):
                raise ConfigException(
                    key, "Boolean setting is not True or False (%s)" % val
                )

        if key.endswith(".port"):
            if not isinstance(val, int):
                raise ConfigException(
                    key, "Invalid port number (%s). Must be an integer." % val
                )
            if val < 1 or val > 65535:
                raise ConfigException(
                    key, "Invalid port number (%s). Must be between 1 and 65535." % val
                )

        if key in INTEGER_RANGES:
            if isinstance(val, bool) or not isinstance(val, int):
                raise ConfigException(key, "%s must be an integer." % key)

            min_value, max_value = INTEGER_RANGES[key]
            if min_value is not None and val < min_value:
                raise ConfigException(key, "%s must be at least %s." % (key, min_value))
            if max_value is not None and val > max_value:
                raise ConfigException(key, "%s must be at most %s." % (key, max_value))

        if key in NUMBER_RANGES:
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                raise ConfigException(key, "%s must be a number." % key)

            min_value, max_value = NUMBER_RANGES[key]
            if min_value is not None and val < min_value:
                raise ConfigException(key, "%s must be at least %s." % (key, min_value))
            if max_value is not None and val > max_value:
                raise ConfigException(key, "%s must be at most %s." % (key, max_value))

        if key == "git.max_connections":
            if type(val) is not int or val < 1:
                raise ConfigException(
                    key, "git.max_connections must be a positive integer."
                )

        if key == "git.timeout":
            if type(val) is not int or val < 1:
                raise ConfigException(key, "git.timeout must be a positive number.")

        if key == "telnet.max_connections":
            if type(val) is not int or val < 1:
                raise ConfigException(
                    key, "telnet.max_connections must be a positive integer."
                )

        if key == "telnet.timeout":
            if type(val) not in [int, float] or val < 1:
                raise ConfigException(key, "telnet.timeout must be a positive number.")

        # Max length of SSH version string is 255 chars including trailing CR and LF
        # https://tools.ietf.org/html/rfc4253
        if key == "ssh.version" and len(val) > 253:
            raise ConfigException(key, "SSH version string too long (%s..)" % val[:5])

        if key == "device.name":
            allowed_chars = string.ascii_letters + string.digits + "+-#_"

            if len(val) > 100:
                raise ConfigException(key, "Name cannot be longer than 100 characters")
            elif len(val) < 1:
                raise ConfigException(key, "Name ought to be at least one character")
            elif any(map(lambda x: x not in allowed_chars, val)):
                raise ConfigException(
                    key,
                    "Please use only characters, digits, any of the following: + - # _",
                )

        if key == "device.desc":
            allowed_chars = string.ascii_letters + string.digits + "+-#_ "
            if len(val) > 100:
                raise ConfigException(key, "Name cannot be longer than 100 characters")
            elif len(val) < 1:
                raise ConfigException(key, "Name ought to be at least one character")
            elif any(map(lambda x: x not in allowed_chars, val)):
                raise ConfigException(
                    key,
                    "Please use only characters, digits, spaces and any of the following: + - # _",
                )

        if key in SERVICE_REGEXES.keys():
            if not re.match(SERVICE_REGEXES[key], val):
                raise ConfigException(key, f"{val} is not valid.")

        return True

    def __repr__(self):
        return self.__config.__repr__()

    def __str__(self):
        return self.__config.__str__()

    def toDict(self):
        """Return all settings as a dict"""
        return self.__config

    def toJSON(self):
        """
        JSON representation of config
        """
        return json.dumps(
            self.__config, sort_keys=True, indent=4, separators=(",", ": ")
        )


class ConfigException(Exception):
    """Exception raised on invalid config value"""

    def __init__(self, key, msg):
        self.key = key
        self.msg = msg

    def __str__(self):
        return "%s: %s" % (self.key, self.msg)

    def __repr__(self):
        return "<%s %s (%s)>" % (self.__class__.__name__, self.key, self.msg)
