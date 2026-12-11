Configuration
========================

Since we have many services, and each service has a few options, we have listed them all for you.

Services Configuration
----------------------

We have gone ahead and listed all the services by their configuration key with a quick description
of the service and when it alerts.

Currently, OpenCanary supports faking the following services natively:

* `ssh`: a Secure Shell server that alerts on login attempts
* `ftp` - a File Transfer Protocol server that alerts on login attempts
* `git` - a Git protocol that alerts on repo cloning
* `http` - an HTTP web server that alerts on login attempts
* `https` - an HTTPS web server that alerts on login attempts
* `httpproxy` - an HTTP web proxy that alerts when there is an attempt to proxy to another page
* `mssql` - an MS SQL server that alerts on login attempts
* `mysql` - an MYSQL server that alerts on login attempts
* `telnet` - a Telnet server that alerts on login attempts
* `snmp` - an SNMP server that alerts on oid requests
* `sip` - a SIP server that alerts on sip requests
* `vnc` - a VNC server that alerts on login attempts
* `redis` - a Redis server that alerts on actions
* `tftp` - a TFTP server that alerts on requests
* `ntp` - an NTP server that alerts on NTP requests.
* `tcpbanner` - a TCPbanner service that alerts on connection and subsequent data received events.
* `ignorelist` - comma-separated ips or CIDRs that will ignore alerting on.

Please note that each service may have other configurations such as `port`. For example, the `tcpbanner` service has a bunch
of extra settings that drastically change the way, the service would interact with an attacker.

The default generated config will include all options, with all services set to `false` (except for `ftp`).

You may also want to fiddle with some of our other services which require a bit more setup;

`smb` - a log watcher for Samba logging files which allows Opencanary to alert on files being opened in a Windows File Share.

For this configuration, you will need to set up your own Windows File Share. Please read the steps over `here <https://github.com/thinkst/opencanary/wiki/Opencanary-and-Samba>`_.

`portscan` - a log watcher that works with iptables to monitor when your Opencanary is being scanned.
At this stage, the portscan module supports the detection of Nmap OS, Nmap FIN, Nmap OS, Nmap NULL, and normal port scans.

Custom HTTP(S) service skins
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

``http.skin`` and ``https.skin`` select one of the built-in skins. To use your
own skin, set ``http.skindir`` to the directory that contains it. HTTPS uses
the same ``http.skindir`` setting.

A skin directory has this layout:

.. code-block:: text

   my_skin/
   ├── index.html      # required: login page, served at /index.html
   ├── 403.html        # required: "forbidden" error page
   ├── 404.html        # required: "not found" error page
   ├── redirect.html   # optional: body of the redirect from / to /index.html
   └── static/         # optional: other assets (CSS, JavaScript, images, ...)

* ``index.html``, ``403.html``, ``404.html`` and ``redirect.html`` must be in
  the root of the skin directory. OpenCanary does not look for them anywhere
  else, including the ``static`` folder.
* In ``index.html``, content between ``<!--STARTERR-->`` and ``<!--ENDERR-->``
  is only shown after a failed login attempt.
* In ``403.html`` and ``404.html``, ``[[URL]]`` is replaced with the requested
  path and ``[[BANNER]]`` with the ``http.banner`` value.
* If ``redirect.html`` is missing, a default redirect body is sent instead.
* Everything in ``static`` is served from the web root, so
  ``static/css/style.css`` is available at ``/css/style.css``. Keep the
  templates above out of ``static``: they are not used from there, and anything
  in ``static`` can be downloaded directly.

Logger Configuration
--------------------

Opencanary allows us to define a bunch of logging/alerting sinks. Below are a list of options you can simply
add to the `logger` section in your config file,

.. code-block:: json

    "logger": {
        "class": "PyLogger",
        "kwargs": {
            "formatters": {
                "plain": {
                    "format": "%(message)s"
                },
                "syslog_rfc": {
                    "format": "opencanaryd[%(process)-5s:%(thread)d]: %(name)s %(levelname)-5s %(message)s"
                }
            },
            "handlers": {
                "console": {
                    "class": "logging.StreamHandler",
                    "stream": "ext://sys.stdout"
                },
                "file": {
                    "class": "logging.FileHandler",
                    "filename": "/var/tmp/opencanary.log"
                },
                "syslog-unix": {
                    "class": "logging.handlers.SysLogHandler",
                    "formatter":"syslog_rfc",
                    "address": [
                        "localhost",
                        514
                    ],
                    "socktype": "ext://socket.SOCK_DGRAM"
                },
                "json-tcp": {
                    "class": "opencanary.logger.SocketJSONHandler",
                    "host": "127.0.0.1",
                    "port": 1514
                },
                "SMTP": {
                    "class": "logging.handlers.SMTPHandler",
                    "mailhost": ["smtp.yourserver.com", 25],
                    "fromaddr": "noreply@yourdomain.com",
                    "toaddrs" : ["youraddress@gmail.com"],
                    "subject" : "OpenCanary Alert"
                },
                "slack":{
                    "class":"opencanary.logger.SlackHandler",
                    "webhook_url":"https://hooks.slack.com/services/..."
                },
                "teams": {
                    "class": "opencanary.logger.TeamsHandler",
                    "webhook_url":"https://my-organisation.webhook.office.com/webhookb2/..."
                },
                "Webhook": {
                    "class": "opencanary.logger.WebhookHandler",
                    "url": "http://domain.example.com/path",
                    "method": "POST",
                    "data": {"message": "%(message)s"},
                    "status_code": 200
                }
            }
        }
    }

Please note that the above are not the only logging options. You can use any Python logging class. The above are the most popular.
You can also head over to Email Alerts for more **SMTP** options that require authentication.

You may want to look through some other python logging options over at `PyLogger page <https://docs.python.org/2/library/logging.handlers.html>`_.

We have provided you with two different formatters. One is the plain message with incident information; the other is the Syslog RFC format. We have already added it to the `syslog-unix` handler for your convenience.

The Twisted Web server `twistd` that OpenCanary uses to provide HTTP services is not affected by these logging options and will log HTTP requests regardless of your configuration, as it is launched with the `--syslog` parameter in `bin/opencanaryd`. This can be undesirable
in some scenarios like when a SIEM is collecting the syslog *and* a ``RotatingFileHandler`` output by OpenCanary and can be mitigated with an rsyslog config like ``if $programname == 'opencanaryd' and ($msg contains 'GET ' or $msg contains 'POST ') then stop``

Environment Variables
---------------------

You can use environment variables in the configuration file to pass confidential information such as passwords or tokens from the host machine to the application.

For example on your host machine you would export your password:

.. code-block:: sh

    export TELNET_PASSWORD=TopsyKretts

And in your config file you would reference it by name proceeded by a dollar sign (`$`):

.. code-block:: python

    "telnet.honeycreds": [
        {
            "username": "admin",
            "password": "$TELNET_PASSWORD"
        }
    ]

> Note: For Windows, you can also use `%TELNET_PASSWORD%`

If you are using the Docker version, you would need to pass the environment variable to the container as well as part of the run command:

.. code-block:: sh

    docker run -e TELNET_PASSWORD ...

For Docker Compose, you would need to add it to the service definition:

.. code-block:: yaml

    service:
      opencanary:
        image: "..."
        environment:
          - TELNET_PASSWORD
        ...

Default Configuration
---------------------

When you generate the default OpenCanary config file using,

.. code-block:: sh

    $ opencanaryd --copyconfig

you will receive a json formatted config file at `/etc/opencanary/opencanary.conf` such as the following,

.. code-block:: json

    {
        "device.node_id": "opencanary-1",
        "ip.ignorelist": [ ],
        "git.enabled": false,
        "git.port" : 9418,
        "git.max_connections": 32,
        "git.timeout": 10,
        "ftp.enabled": true,
        "ftp.port": 21,
        "ftp.banner": "FTP server ready",
        "http.banner": "Apache/2.2.22 (Ubuntu)",
        "http.enabled": false,
        "http.port": 80,
        "http.skin": "nasLogin",
        "http.skin.list": [
            {
                "desc": "Plain HTML Login",
                "name": "basicLogin"
            },
            {
                "desc": "Synology NAS Login",
                "name": "nasLogin"
            }
        ],
        "https.enabled": false,
        "https.port": 443,
        "https.skin": "nasLogin",
        "https.certificate": "/etc/ssl/opencanary/opencanary.pem",
        "https.key": "/etc/ssl/opencanary/opencanary.key",
        "httpproxy.enabled" : false,
        "httpproxy.port": 8080,
        "httpproxy.skin": "squid",
        "httproxy.skin.list": [
            {
                "desc": "Squid",
                "name": "squid"
            },
            {
                "desc": "Microsoft ISA Server Web Proxy",
                "name": "ms-isa"
            }
        ],
        "logger": {
            "class": "PyLogger",
            "kwargs": {
                "formatters": {
                    "plain": {
                        "format": "%(message)s"
                    }
                },
                "handlers": {
                    "console": {
                        "class": "logging.StreamHandler",
                        "stream": "ext://sys.stdout"
                    },
                    "file": {
                        "class": "logging.FileHandler",
                        "filename": "/var/tmp/opencanary.log"
                    }
                }
            }
        },
        "portscan.enabled": false,
        "portscan.logfile":"/var/log/kern.log",
        "portscan.synrate": 5,
        "portscan.nmaposrate": 5,
        "portscan.lorate": 3,
        "smb.auditfile": "/var/log/samba-audit.log",
        "smb.enabled": false,
        "mysql.enabled": false,
        "mysql.port": 3306,
        "mysql.banner": "5.5.43-0ubuntu0.14.04.1",
        "ssh.enabled": false,
        "ssh.port": 22,
        "ssh.version": "SSH-2.0-OpenSSH_5.1p1 Debian-4",
        "redis.enabled": false,
        "redis.port": 6379,
        "redis.max_arg_length": 30,
        "redis.max_bulk_string_length": 65536,
        "redis.timeout": 5,
        "redis.timeout": 10,
        "redis.max_connections": 128,
        "rdp.enabled": false,
        "rdp.port": 3389,
        "sip.enabled": false,
        "sip.port": 5060,
        "snmp.enabled": false,
        "snmp.port": 161,
        "ntp.enabled": false,
        "ntp.port": "123",
        "tftp.enabled": false,
        "tftp.port": 69,
        "tcpbanner.maxnum":10,
        "tcpbanner.enabled": false,
        "tcpbanner_1.enabled": false,
        "tcpbanner_1.port": 8001,
        "tcpbanner_1.datareceivedbanner": "",
        "tcpbanner_1.initbanner": "",
        "tcpbanner_1.alertstring.enabled": false,
        "tcpbanner_1.alertstring": "",
        "tcpbanner_1.keep_alive.enabled": false,
        "tcpbanner_1.keep_alive_secret": "",
        "tcpbanner_1.keep_alive_probes": 11,
        "tcpbanner_1.keep_alive_interval":300,
        "tcpbanner_1.keep_alive_idle": 300,
        "telnet.enabled": false,
        "telnet.port": "23",
        "telnet.banner": "",
        "telnet.max_connections": 64,
        "telnet.timeout": 120,
        "telnet.honeycreds": [
            {
                "username": "admin",
                "password": "$pbkdf2-sha512$19000$bG1NaY3xvjdGyBlj7N37Xw$dGrmBqqWa1okTCpN3QEmeo9j5DuV2u1EuVFD8Di0GxNiM64To5O/Y66f7UASvnQr8.LCzqTm6awC8Kj/aGKvwA"
            },
            {
                "username": "admin",
                "password": "admin1"
            }
        ],
        "mssql.enabled": false,
        "mssql.version": "2012",
        "mssql.port":1433,
        "vnc.enabled": false,
        "vnc.port":5000
    }

Other Configuration Options
---------------------------

These configuration options are also available.

.. list-table::
   :header-rows: 1

   * - Option Key
     - Default
     - Description
   * - device.listen_addr
     - ""
     - Controls which IP interface the Git, RDP, Redis, and VNC modules bind to.
   * - git.max_connections
     - 32
     - Maximum number of concurrent connections accepted by the Git module.
   * - git.timeout
     - 10
     - Seconds a Git connection may remain inactive before it is closed.
   * - redis.max_arg_length
     - 30
     - Maximum Redis command/argument bytes recorded in a single alert field.
   * - redis.max_bulk_string_length
     - 65536
     - Maximum declared RESP bulk string length accepted by the Redis module.
   * - redis.timeout
     - 10
     - Seconds a Redis connection may remain idle before timing out.
   * - redis.max_connections
     - 128
     - Maximum concurrent Redis connections; set to 0 to disable the limit.
   * - telnet.max_connections
     - 64
     - Maximum number of concurrent connections accepted by the Telnet module. The default matches systemd socket units using ``Accept=yes``.
   * - telnet.timeout
     - 120
     - Seconds a Telnet connection may remain inactive before it is closed.

TCP Resource Limits
~~~~~~~~~~~~~~~~~~~

The MongoDB, MSSQL, MySQL, RDP, VNC and TCP banner listeners limit concurrent connections and idle time. They also support optional limits on total connection lifetime.

Use the prefixes ``mongodb``, ``mssql``, ``mysql``, ``rdp``, ``vnc`` or a specific banner instance such as ``tcpbanner_1`` for the following options:

.. list-table::
   :header-rows: 1

   * - Option Key
     - Default
     - Description
   * - <prefix>.max_connections
     - 10 for MongoDB; 32 otherwise
     - Maximum concurrent accepted connections per listener. Excess connections are closed immediately.
   * - <prefix>.idle_timeout
     - 1800 for MongoDB, 15 for MSSQL, 10 for MySQL, 30 for RDP, 20 for VNC, and 60 for TCP banners. TCP banners with keepalive enabled have no application idle timeout by default.
     - Seconds without incoming data before the connection is aborted. For MongoDB and MSSQL, only a complete message or packet resets this timer.
   * - <prefix>.max_duration
     - 0 for MongoDB, MSSQL and TCP banner; 60 otherwise
     - Maximum connection lifetime in seconds, even when the client keeps sending data. Set to 0 for no total lifetime limit.
   * - mongodb.max_buffer_size
     - 16777216 (16 MiB)
     - Maximum receive buffer and declared message size in bytes, capped at 48000000. The handshake always advertises MongoDB's standard 48000000-byte message limit and 16 MiB BSON document limit. Messages exceeding the configured receive limit cause the connection to close.

A ``max_duration`` of 0 disables the connection lifetime limit. A partial MongoDB message must complete within 30 seconds of its first bytes. Set ``idle_timeout`` explicitly to apply an application idle timeout to a banner instance's keepalive connections. TCP keepalive probes do not reset this timer.

Contact
-------

Should you have any other questions regarding configuration or setup, please do not hesitate to contact us on `GitHub <https://github.com/thinkst/opencanary>`_.
