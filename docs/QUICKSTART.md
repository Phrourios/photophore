# Quickstart

Install the hub and run your first scan on one Linux machine. Allow 15 minutes.

!!! tip "Want an answer first?"
    The [quick check](CHECK.md) lists open AI services on your network in about a minute, with nothing to install.

## Before you start

| You need | Details |
|---|---|
| A Linux machine | Debian, Ubuntu, Fedora, Rocky Linux or Raspberry Pi OS, with 1 GB of free memory |
| Your network range | For example `192.168.1.0/24` |
| Permission | Scan networks you own or have permission to test |

Install the tools for your system:

=== "Debian 13"

    ```sh
    sudo apt install git nmap python3-venv docker.io docker-compose
    sudo usermod -aG docker "$USER"    # then log out and in
    ```

=== "Ubuntu 24.04"

    ```sh
    sudo apt install git nmap python3-venv docker.io docker-compose-v2
    sudo usermod -aG docker "$USER"    # then log out and in
    ```

=== "Fedora, Rocky Linux"

    ```sh
    sudo dnf install git nmap python3
    ```

    Use the installer in step 1, or add Docker Engine from Docker's own repository.

## 1. Start the hub

```sh
git clone https://github.com/Phrourios/photophore.git ~/photophore
cd ~/photophore
```

=== "Docker Compose"

    ```sh
    docker compose -f deploy/docker/compose.published.yaml up -d
    ```

    This pulls `ttindall/photophore:0.4.0` for amd64 or arm64, and starts the hub and the ingest app. You need Docker Engine on Linux. Docker Desktop does not support the host networking Photophore uses. More options are in the [Docker guide](https://github.com/Phrourios/photophore/blob/master/deploy/docker/README.md).

=== "Installer, no Docker"

    You need Python 3.12 or newer. Debian 12 ships 3.11, so use Docker there. The installer uses no sudo and downloads nothing, so you install the pinned packages between its two runs:

    ```sh
    ./scripts/install.sh --port 8420    # creates the venv, then stops with "the venv is missing" (expected)
    ~/.local/share/photophore/venv/bin/pip install --require-hashes -r requirements.lock.txt
    ./scripts/install.sh --port 8420    # finishes
    ```

    Start the hub and the ingest app, each in its own terminal:

    ```sh
    ~/.local/share/photophore/bin/photophore
    ~/.local/share/photophore/bin/photophore-ingest
    ```

    To keep them running after you log out, use the user units in [Install and operate](DEPLOY.md#run-as-a-service).

## 2. Create your account

=== "Docker Compose"

    1. Copy the one-time setup token from the log:

        ```sh
        docker compose -f deploy/docker/compose.published.yaml logs hub
        ```

    2. Open `http://127.0.0.1:8420/setup`.
    3. Paste the token and choose a password of 15 characters or more.

=== "Installer, no Docker"

    1. Copy the one-time setup token from the terminal that runs `photophore`.
    2. Trust the hub's own certificate authority in your browser: `~/.local/share/photophore/data/tls/ca.crt.pem`.
    3. Open `https://127.0.0.1:8420/setup`, paste the token and choose a password of 15 characters or more.

The hub makes a new token each time it starts, until an account exists.

## 3. Add the scanner

1. In the console, open **Sensors** and register a sensor named `scanner-1` with kind `scanner`. Enter `127.0.0.1` as its allowed source.
2. Copy the key. The page shows it once. Save it, then create the config:

    ```sh
    sudo mkdir -p /etc/photophore-scanner
    sudo install -m 600 /dev/null /etc/photophore-scanner/key
    sudo nano /etc/photophore-scanner/key    # paste the key and save
    sudo cp sensors/scanner/scanner.example.toml /etc/photophore-scanner/scanner.toml
    sudo nano /etc/photophore-scanner/scanner.toml
    ```

3. Set these values:

    | Setting | Docker Compose | Installer |
    |---|---|---|
    | `hub_url` | `http://127.0.0.1:8421` | `https://127.0.0.1:8421` |
    | `ca_file` | leave it out | the full path of `~/.local/share/photophore/data/tls/ca.crt.pem` |
    | `include` | your range, such as `["192.168.1.0/24"]` | the same |
    | `deny` | devices the scanner must leave alone | the same |
    | `top_ports` | `100` for a quick first run | the same |

    `deny` wins over `include`. The scanner refuses an address outside `include`.

## 4. Run your first scan

```sh
cd ~/photophore/sensors/scanner
sudo python3 -B -m photophore_scanner --config /etc/photophore-scanner/scanner.toml scope-check 192.168.1.10
sudo python3 -B -m photophore_scanner --config /etc/photophore-scanner/scanner.toml run
```

The first command tells you if an address is in scope. The second scans your range and sends signed events to the hub. The nmap scan needs `sudo`. A full home network can take several minutes.

Open **Findings** in the console. An AI service that answers without a login is at the top, with the fix. [Secure your self-hosted AI](SECURE-AI.md) has the steps for each service.

## What happens next

The first scan becomes your baseline. For 14 days the hub learns what is normal: it records everything and alerts you about serious events, such as an AI server with no login or a call to a decoy. After that you review the list and switch to production, and the hub alerts on changes too. [Learning period](LEARNING.md) explains the switch.

To scan on a timer as a user without root, follow [Install the scanner as a service](sensors/scanner.md#install-on-debian-13).

??? question "Something did not work?"

    **The setup page does not open.** Check the hub with `docker compose -f deploy/docker/compose.published.yaml ps`. The hub listens on `127.0.0.1` of its own machine. From another device, use an SSH tunnel: `ssh -N -L 8420:127.0.0.1:8420 user@hub-machine`.

    **The scan runs and the hub shows nothing.** The scanner keeps events it could not send and tries again on the next run. Check `hub_url`, and check that the allowed source on the Sensors page is `127.0.0.1`.

    **You want to test the whole path without your network.** With the installer, run `~/.local/share/photophore/venv/bin/python scripts/smoke.py` from the checkout. It starts six fake AI servers on loopback and uses a temporary data folder.

    Still stuck? Ask in [Discussions](https://github.com/Phrourios/photophore/discussions).

??? note "Install with an AI agent"

    This section is for operators who want an agent to drive the install. The
    manual path above is the recommended path. Run the commands yourself and
    keep the secrets in your own hands.

    !!! warning "An agent must not handle secrets"
        Do not give an AI agent the setup token, sensor keys, `env` files,
        `.env` values, alert channel secrets or private keys. An agent must not
        read the setup token from the hub log, write `/etc/photophore/*`, or
        paste a key into a file or chat. If an agent needs a command run, you
        type the secret step.

    What an agent may do safely: clone the repository, create the virtual
    environment, run `pip install --require-hashes -r requirements.lock.txt`,
    start the hub on loopback, and run `scripts/smoke.py` against a temporary
    `PHOTOPHORE_DATA` directory. It must stop before account creation and
    sensor registration. You do those steps in the browser and at the terminal.

## Next steps

- [Send alerts](ALERTS.md) to chat, email or a webhook.
- [Add a sensor](sensors/host.md) to the machine that runs your models.
- [Set a decoy](sensors/honeypot.md) on an address nobody should use.
- [Back up the hub](DEPLOY.md#backups). Its data folder holds your accounts and keys.
