FROM debian:bookworm-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends cmake g++ make libssl-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY CMakeLists.txt ./
COPY src ./src
COPY tests ./tests
COPY docs ./docs
RUN cmake -S . -B /build -DCMAKE_BUILD_TYPE=Release && cmake --build /build -j2 && ctest --test-dir /build --output-on-failure && cmake --install /build --prefix /staging

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends libssl3 python3 && rm -rf /var/lib/apt/lists/*
COPY --from=build /staging/bin/satlab /usr/local/bin/satlab
COPY --from=build /staging/share/satlab /workbench
USER 65534:65534
EXPOSE 8080
ENTRYPOINT ["satlab"]
