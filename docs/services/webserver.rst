Linux Web Server
================

Inside ~/.opencanary.conf:

.. code-block:: json

   {
    "ftp.banner": "FTP server ready",
    "ftp.enabled": true,
    "ftp.port":21,
    "http.banner": "Apache/2.2.22 (Ubuntu)",
    "http.enabled": true,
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
    "https.enabled": true,
    "https.port": 443,
    "https.skin": "nasLogin",
    "https.certificate": "/etc/ssl/opencanary/opencanary.pem",
    "https.key": "/etc/ssl/opencanary/opencanary.key",
    "ssh.enabled": true,
    "ssh.port": 8022,
    "ssh.version": "SSH-2.0-OpenSSH_5.1p1 Debian-4",
    // [..] # logging configuration
   }

Custom skins
------------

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
