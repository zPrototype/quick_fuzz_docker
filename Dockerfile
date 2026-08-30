FROM ubuntu:24.04
ARG LLVM=18
ENV DEBIAN_FRONTEND=noninteractive
SHELL ["/bin/bash", "-c"]

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential make cmake ninja-build pkg-config \
        autoconf automake libtool bison flex gawk \
        git wget curl ca-certificates \
        libclang-rt-18-dev \
        libjpeg-turbo8-dev \
        clang-${LLVM} llvm-${LLVM} llvm-${LLVM}-dev lld-${LLVM} \
        python3 python3-dev python3-pip python3-venv python3-pil \
        unzip zip xz-utils tar xxd vim gdb file libsodium-dev libssl-dev zlib1g-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN update-alternatives --install /usr/bin/clang clang /usr/bin/clang-${LLVM} 100 \
    && update-alternatives --install /usr/bin/clang++ clang++ /usr/bin/clang++-${LLVM} 100 \
    && update-alternatives --install /usr/bin/llvm-config llvm-config /usr/bin/llvm-config-${LLVM} 100

RUN git clone --depth 1 --branch stable \
        https://github.com/AFLplusplus/AFLplusplus /tmp/aflpp \
    && make -C /tmp/aflpp source-only LLVM_CONFIG=llvm-config-${LLVM} \
    && make -C /tmp/aflpp install \
    && rm -rf /tmp/aflpp

ENV PATH="/root/.cargo/bin:${PATH}"

RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y

RUN cargo install casr

RUN bash -c "$(curl -fsSL https://gef.blah.cat/sh)"

RUN cd /tmp/ && python3 -m venv .venv && source /tmp/.venv/bin/activate && pip3 install afl-overseer textual

COPY ../afl_dashboard.py /fuzz/afl_dashboard.py

WORKDIR /fuzz
ENTRYPOINT ["/bin/bash"]