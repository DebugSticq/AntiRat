# AntiRat sandbox runner: Minecraft + Fabric (headless) with the observer agent.
# Build: ./build.sh  (needs internet while building; the finished container runs without any network)
ARG JDK_IMAGE=eclipse-temurin:25-jdk

FROM ${JDK_IMAGE} AS build
RUN apt-get update && apt-get install -y --no-install-recommends python3 ca-certificates && rm -rf /var/lib/apt/lists/*
ARG MC_VERSION=26.3
ARG NO_ASSETS=0
# Minecraft, Fabric, Fabric API and the world template first: this layer stays cached when only the agent changes.
COPY prepare.py /build/
RUN python3 /build/prepare.py --mc "$MC_VERSION" --out /opt/mc $( [ "$NO_ASSETS" = 1 ] && echo --no-assets )
# Dedicated server for the optional fake multiplayer join (own layer: does not invalidate the one above)
COPY prepare_server.py /build/
RUN python3 /build/prepare_server.py --mc "$MC_VERSION" --out /opt/mc
COPY Observe.java /build/
COPY selftest /build/selftest
# Compile the observer against the game's own ASM and run its self-test (the build fails if a hook is broken).
RUN ASM=$(find /opt/mc/libraries/org/ow2/asm/asm -name 'asm-*.jar' | sort | tail -n1) \
 && mkdir -p /build/cls /opt/sb \
 && javac --release 21 -nowarn -cp "$ASM" -d /build/cls /build/Observe.java \
 && printf 'Premain-Class: de.antirat.sandbox.Observe\n' > /build/manifest.txt \
 && jar cfm /opt/sb/observe.jar /build/manifest.txt -C /build/cls . \
 && python3 /build/selftest/run.py "$ASM" /opt/sb/observe.jar \
 && (chmod -R a+rX /opt/mc/world-template 2>/dev/null || true)

FROM ${JDK_IMAGE}
RUN apt-get update && apt-get install -y --no-install-recommends \
      python3 xvfb xauth xdotool tzdata mesa-utils libgl1 libgl1-mesa-dri libglx-mesa0 libegl1 libgbm1 libvulkan1 mesa-vulkan-drivers \
      libxrandr2 libxcursor1 libxi6 libxxf86vm1 libxtst6 libxext6 libxrender1 libxinerama1 fonts-dejavu-core \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd -g 10001 player && useradd -u 10001 -g 10001 -d /home/player -s /usr/sbin/nologin player \
 && mkdir -p /sb/game /sb/out /sb/mods /sb/ca /sb/key /home/player && chown -R 10001:10001 /sb /home/player
COPY --from=build /opt/mc /opt/mc
COPY --from=build /opt/sb/observe.jar /opt/sb/observe.jar
COPY launch.py decoys.py /opt/sb/
USER 10001:10001
WORKDIR /sb/game
ENV HOME=/home/player
ENTRYPOINT ["python3", "/opt/sb/launch.py"]
