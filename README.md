This is a small docker setup for fuzzing on a M1 Mac.

The structure on the host looks like this:

```bash
~/fuzzing/dockertest ❯ tree
.
├── afl-dashboard.py
├── corpus
├── Dockerfile
├── exchange
│   ├── build.sh
│   ├── gen_seeds.py
│   ├── harness.cc
│   └── run.sh
├── findings
└── README.md

4 directories, 7 files
```

The built container gets started like this:
```bash
docker run --rm -it --shm-size=2g --security-opt seccomp=unconfined -v "$(pwd)/corpus:/fuzz/corpus" -v "$(pwd)/findings:/fuzz/findings" -v "$(pwd)/exchange:/fuzz/exchange" --name larry_bird aflpp-arm64
```

After that inside the container in /fuzz the steps are:

1. Run `./exchange/build.sh` which then clones the target into /fuzz and then does the necessary compiles, depending on target and fuzzer.

2. Run `python3 exchange/gen_seeds.py` which should then write the seeds to the corpus directory. The seeds always depend on the target and the goal. 

3. Run `./exchange/run.sh` which should then start a multi-worker AFL++ campaign against the fuzz target. 1 primary (-M main) + cmplog + mopt + plain secondaries, up to WORKERS total.
