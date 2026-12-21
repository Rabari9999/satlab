FROM debian:bookworm-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends cmake g++ libssl-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY CMakeLists.txt ./
COPY src ./src
COPY tests ./tests
RUN cmake -S . -B /build -DCMAKE_BUILD_TYPE=Release && cmake --build /build -j2 && ctest --test-dir /build --output-on-failure

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends libssl3 python3 && rm -rf /var/lib/apt/lists/*
COPY --from=build /build/satlab /usr/local/bin/satlab
COPY docs /workbench
USER 65534:65534
EXPOSE 8080
ENTRYPOINT ["satlab"]
