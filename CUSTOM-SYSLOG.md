# APPLICATION LOG FILE

## Provider-owned logging and configuration

The provider owns one `ARDENT_LOGGING_CTX` per provider instance. The logger is
constructed after the provider loads its OpenSSL core functions, before
BIO/library-context setup and self-tests. It is freed only after dependent
subsystems stop and the provider teardown message is emitted.

All logging settings come from the OpenSSL provider configuration file. They
are loaded during logger construction and remain immutable for that logger's
lifetime. See [resources/ardentmodule.cnf](resources/ardentmodule.cnf).

| Sink | Activation key | Level key | Additional required keys |
| --- | --- | --- | --- |
| Syslog | `logging.syslog.activate` | `logging.syslog.level` | None |
| Standard error | `logging.stderr.activate` | `logging.stderr.level` | None |
| External logger | `logging.extlog.activate` | `logging.extlog.level` | `logging.extlog.filepath`, `logging.extlog.functions` |

Omitting an activation key defaults to off. Its value is enabled only when the
configuration string is exactly `1`; `0`, an empty or omitted value, and every
other string leave that sink inactive.

Omitting a level defaults to `ERROR`. Levels range from `FATAL` through `DEBUG`;
the aliases `EMERG`, `EMERGENCY`, `CRIT`, `CRITICAL`, `ERR`, and `WARN` are
accepted. An unrecognized level resolves to `FATAL`. The external wrapper uses
the more restrictive of its configured level and the external instance's
reported level.

Every requested sink is attempted before the constructor makes the final startup
decision. If at least one sink is requested and none starts, construction fails.
No requested sinks is a valid, silent logger. A requested sink may fail while
other requested sinks continue successfully. Sink registration is private to
logger construction, not a runtime service.

## External logger instance ABI

`SINK_FUNCTIONS` uses `new_fn`/`free_fn` instead of `init_fn`/`fini_fn`.
External logger shared objects built against the old ABI must be updated and
rebuilt.

- `new_fn(prov_ctx)` returns an owned instance or `NULL` on failure.
- `free_fn(sink_ctx)` releases that instance.
- `name_fn(sink_ctx)` and `level_fn(sink_ctx)` report instance metadata.
- `write_fn(sink_ctx, level, module, fmt, args)` and
  `write_data_fn(sink_ctx, level, module, label, bytes, bytes_len)` receive the
  instance owned by the wrapper.

The wrapper validates the complete table, owns the loaded library and external
instance, and frees the instance before unloading the library. Writes and
sink descriptions use the logger mutex. Each text sink receives a fresh
`va_list`. Callbacks must not recursively write through the same logger. The
updated example is
[example/external_logging/external_logging.c](example/external_logging/external_logging.c).
The external entropy `STUB_FUNCTIONS` ABI is unchanged.

## Logging to an ARDent-specific syslog file

The syslog sink is enabled by the provider configuration:

```text
[logging_sect]
syslog = syslog_sect

[syslog_sect]
activate=1
level=INFO
```

Only the exact string `activate=1` enables the sink. Then configure rsyslog
routing to collect the emitted messages. Provider and seed messages begin with
module prefixes such as `ARDENT-PROV`, `ARDENT-SEED`, and `SEED-*`. These
prefixes can route ARDent messages into an alternative file instead of the
default/global syslog file. Other module labels require additional rsyslog
rules.

## Configure rsyslog

Create a low-numbered rsyslog rule file so it is processed before a default rule
has already discarded or routed the message:

```bash
sudoedit /etc/rsyslog.d/10-ardent.conf
```

Add a routing rule for the known ARDent prefixes:

```text
# Route ARDent provider and seed-source messages to their own file.
if ($msg contains "ARDENT-" or $msg contains "SEED-") then {
    action(type="omfile" file="/var/log/ardent.log")
    stop
}
```

The rule should match actual module prefixes in the emitted `syslog()` message.
Keep routing rules aligned with the module names used by the provider.

## Set file permissions

Create the destination and assign ownership expected by the local rsyslog
installation. On Debian/Ubuntu systems, rsyslog commonly uses the `syslog` user
and `adm` group:

```bash
sudo touch /var/log/ardent.log
sudo chown syslog:adm /var/log/ardent.log
sudo chmod 640 /var/log/ardent.log
```

For another distribution or rsyslog account, use the account and group shown by
its service configuration rather than assuming these names.

## Reload rsyslog

Validate the rsyslog configuration before restarting, if that validation tool is
available:

```bash
sudo rsyslogd -N1
sudo systemctl restart rsyslog
```

Check service status and the custom log:

```bash
sudo systemctl status rsyslog
sudo tail -f /var/log/ardent.log
```
