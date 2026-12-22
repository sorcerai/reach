# Stage 1: Build reach-supervisor
# Base images pinned to multi-arch index digests (verified with
# `docker buildx imagetools inspect <image>`; tag kept for readability).
FROM rust:1.94-bookworm@sha256:6ae102bdbf528294bc79ad6e1fae682f6f7c2a6e6621506ba959f9685b308a55 AS builder

WORKDIR /build
COPY Cargo.toml Cargo.lock* ./
COPY crates/ crates/

RUN cargo build --release -p reach-supervisor

# Stage 2: reach-base — stable runtime layer prefix (OS deps, Chrome, Node,
# Playwright, noVNC). Kept ahead of the app layers so app rebuilds reuse it.
FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09 AS reach-base

ENV DEBIAN_FRONTEND=noninteractive
ENV DISPLAY=:99
ENV HOME=/home/sandbox

# Layer 1: System deps — display, VNC, window manager, X11 tools, network
# debug tooling. The network tools (iproute2, net-tools, dnsutils, jq) are
# load-bearing for any agent that needs to introspect ports, sockets, or
# DNS from inside the sandbox. Without them, debugging "is chrome's CDP
# port actually listening?" requires apt-get inside a running container,
# which is slow and bloats the layer.
RUN apt-get update && apt-get install -y --no-install-recommends \
    xvfb \
    x11vnc \
    openbox \
    xdotool \
    scrot \
    xclip \
    x11-xserver-utils \
    fonts-noto-core \
    fonts-noto-mono \
    dbus-x11 \
    curl \
    wget \
    ca-certificates \
    gnupg \
    iproute2 \
    net-tools \
    dnsutils \
    iputils-ping \
    jq \
    procps \
    less \
    python3 \
    python3-pip \
    libatomic1 \
    && rm -rf /var/lib/apt/lists/*

# Layer 2: Google Chrome (amd64 only — there is no arm64 Linux Chrome build).
ARG TARGETARCH
RUN if [ "$TARGETARCH" = "amd64" ]; then \
      curl -fsSL https://dl.google.com/linux/linux_signing_key.pub \
        | gpg --dearmor -o /usr/share/keyrings/google-chrome.gpg \
      && echo "deb [arch=amd64 signed-by=/usr/share/keyrings/google-chrome.gpg] http://dl.google.com/linux/chrome/deb/ stable main" \
        > /etc/apt/sources.list.d/google-chrome.list \
      && apt-get update && apt-get install -y --no-install-recommends google-chrome-stable \
      && rm -rf /var/lib/apt/lists/*; \
    fi

# Layer 3: Node.js + computer-use-mcp
RUN curl -fsSL https://deb.nodesource.com/setup_22.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && npm install -g computer-use-mcp \
    && rm -rf /var/lib/apt/lists/*

ENV PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright

# Layer 4: Playwright + Scrapling + websockify
RUN pip install --break-system-packages \
    playwright \
    "scrapling[fetchers]" \
    websockify \
    && apt-get update \
    && playwright install-deps chromium \
    && playwright install chromium \
    && scrapling install \
    && rm -rf /var/lib/apt/lists/*

# Layer 5: noVNC
RUN git_url="https://github.com/novnc/noVNC.git" && \
    apt-get update && apt-get install -y --no-install-recommends git && \
    git clone --branch v1.5.0 --depth 1 $git_url /opt/noVNC && \
    git clone --branch v0.12.0 --depth 1 https://github.com/novnc/websockify /opt/noVNC/utils/websockify && \
    apt-get purge -y git && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*

# Stage 3: Reach app layers — binaries, scripts, config, user. Only these
# rebuild on app changes; reach-base above stays cached.
FROM reach-base

# Layer 6: reach-supervisor binary
COPY --from=builder /build/target/release/reach-supervisor /usr/local/bin/reach-supervisor

COPY scripts/reach-chrome /usr/local/bin/reach-chrome
COPY scripts/reach-wallpaper /usr/local/bin/reach-wallpaper
COPY scripts/reach-home /usr/local/bin/reach-home
RUN chmod +x /usr/local/bin/reach-chrome /usr/local/bin/reach-wallpaper /usr/local/bin/reach-home \
    && mkdir -p /etc/chromium/policies/managed /opt/reach \
    && chmod -R a+rX /opt/ms-playwright
COPY assets/home.html /opt/reach/home.html
COPY assets/reach-banner.js /opt/noVNC/reach-banner.js
RUN chmod -R a+rX /opt/reach /opt/noVNC/reach-banner.js
COPY config/chrome-policies.json /etc/chromium/policies/managed/reach.json

# Layer 7: User + permissions + X11 socket dir
RUN useradd -m -s /bin/bash sandbox \
    && mkdir -p /tmp/.X11-unix \
    && chmod 1777 /tmp/.X11-unix

# Chrome policies — disable auto-updates, first-run
COPY config/chrome-policies.json /etc/opt/chrome/policies/managed/reach.json

# Openbox config and Chrome profiles
RUN mkdir -p /home/sandbox/.config/openbox /home/sandbox/.config/google-chrome-profiles
COPY config/openbox-rc.xml /home/sandbox/.config/openbox/rc.xml
RUN chown -R sandbox:sandbox /home/sandbox

USER sandbox
WORKDIR /home/sandbox

# Allow Docker port-forwarded host checks (e.g. -p 127.0.0.1:8400:8400) to reach /health inside the container.
ENV REACH_SUPERVISOR_HOST=0.0.0.0

EXPOSE 5900 6080 8400

ENTRYPOINT ["reach-supervisor"]
