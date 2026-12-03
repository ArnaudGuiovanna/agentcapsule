# The capacity of an existing installation: how many VMs run at once
# (max_active) and how much disk the agents' volumes may reserve
# (storage_mib). Both come from the installation profile; this host
# operation changes them in place, without an update.
CAPACITY_VMM_MIB = 256  # each VMM's headroom, as the runtime's cgroup and planner count it
CAPACITY_RESERVE = 0.10  # host memory kept free (AgentCapsuleHostMemoryLow, docs/worker.md)
MAX_ACTIVE_LIMIT = 1000
STORAGE_MIB_LIMIT = 1 << 40  # ConfigureHostStorage's bound


def meminfo():
    values = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[2] == "kB":
            values[fields[0].rstrip(":")] = int(fields[1]) // 1024
    if "MemAvailable" not in values or "MemTotal" not in values:
        raise ValueError("/proc/meminfo does not report MemAvailable and MemTotal")
    return values


def host_budget(cfg):
    """The vCPUs and memory that set checks max_active against: the worker's
    configured budgets, otherwise the CPUs it may use and the memory
    available now, less 10 % of the host's memory kept free. Without a
    configured budget, the worker gives VMs the whole memory available when
    it starts (internal/worker/provisioning_linux.go)."""
    provisioning = cfg.get("provisioning") or {}
    memory = meminfo()
    vcpus = provisioning.get("deployment_vcpus") or len(os.sched_getaffinity(0))
    if provisioning.get("deployment_memory_mib"):
        return dict(vcpus=vcpus, memory_mib=provisioning["deployment_memory_mib"], memory_source="configured")
    reserve = int(memory["MemTotal"] * CAPACITY_RESERVE)
    return dict(vcpus=vcpus, memory_mib=max(memory["MemAvailable"] - reserve, 0), memory_source="available",
                available_mib=memory["MemAvailable"], reserve_mib=reserve)


def vms_that_fit(budget, vm):
    return min(budget["vcpus"] // vm["vcpus"], budget["memory_mib"] // (vm["memory_mib"] + CAPACITY_VMM_MIB))


def capacity_vm(vcpus, memory_mib):
    # The size each slot must hold; the defaults are the Pi template's.
    vm = dict(vcpus=2 if vcpus is None else vcpus, memory_mib=2048 if memory_mib is None else memory_mib)
    if not 1 <= vm["vcpus"] <= 8 or not 128 <= vm["memory_mib"] <= 8192:
        raise ValueError("--vm-vcpus takes 1 to 8 and --vm-memory-mib 128 to 8192")
    return vm


def check_max_active(max_active, budget, vm):
    if type(max_active) is not int or not 1 <= max_active <= MAX_ACTIVE_LIMIT:
        raise ValueError(f"--max-active takes 1 to {MAX_ACTIVE_LIMIT}")
    fits = vms_that_fit(budget, vm)
    if max_active > fits:
        source = ("the configured budget" if budget["memory_source"] == "configured" else
                  "the memory available now, less 10 % of the host's memory")
        raise ValueError(f"max_active {max_active} needs {max_active * vm['vcpus']} vCPUs and "
                         f"{max_active * (vm['memory_mib'] + CAPACITY_VMM_MIB)} MiB for VMs of {vm['vcpus']} vCPUs and "
                         f"{vm['memory_mib']} MiB (each with {CAPACITY_VMM_MIB} MiB for its VMM); this host has "
                         f"{budget['vcpus']} vCPUs and {budget['memory_mib']} MiB ({source}): at most {fits} fit. "
                         "Let running agents sleep first, or give the size of smaller agents with --vm-vcpus and --vm-memory-mib")
    return fits


def check_storage(storage_mib, root):
    if type(storage_mib) is not int or not 64 <= storage_mib <= STORAGE_MIB_LIMIT:
        raise ValueError("--storage-mib takes 64 MiB or more")
    path = Path(root)
    while not path.exists():
        path = path.parent
    st = os.statvfs(path)
    size = st.f_blocks * st.f_frsize >> 20
    if storage_mib > size:
        raise ValueError(f"--storage-mib {storage_mib} is more than the {size} MiB file system that holds the volumes")
    return size


def installed_capacity():
    cfg = read(ETC / "worker.json")
    profile = read(STATE / "profile.json")
    return cfg, profile, dict(max_active=cfg["max_active"], storage_mib=profile["storage_mib"])


def refuse_during_transition():
    if (STATE / "maintenance").exists() or (STATE / "admissions-paused").exists():
        raise ValueError("finish the host maintenance operation first")
    transition = STATE / "transition.json"
    if transition.is_file():
        owner = read(transition)["operation_id"]
        if read(opdir(owner) / "status.json")["state"] != "succeeded":
            raise ValueError("resume or finish host operation " + owner + " first")


def show_capacity(args):
    cfg, profile, values = installed_capacity()
    vm = capacity_vm(args.vm_vcpus, args.vm_memory_mib)
    budget = host_budget(cfg)
    return {"schema": SCHEMA, **values, "budget": budget, "vm": vm, "vms_that_fit": vms_that_fit(budget, vm)}


def set_capacity(args):
    if args.max_active is None and args.storage_mib is None:
        raise ValueError("give --max-active, --storage-mib or both")
    if not current():
        raise ValueError("no installation on this host")
    STATE.mkdir(mode=0o700, exist_ok=True)
    OPERATIONS.mkdir(mode=0o700, exist_ok=True)
    with (STATE / "submit.lock").open("a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        refuse_during_transition()
        cfg, _, before = installed_capacity()
        after = dict(before)
        if args.max_active is not None:
            after["max_active"] = args.max_active
        if args.storage_mib is not None:
            after["storage_mib"] = args.storage_mib
        vm = capacity_vm(args.vm_vcpus, args.vm_memory_mib)
        if after == before:
            return {"schema": SCHEMA, "changed": False, **before}
        if after["max_active"] != before["max_active"]:
            check_max_active(after["max_active"], host_budget(cfg), vm)
        if after["storage_mib"] != before["storage_mib"]:
            check_storage(after["storage_mib"], cfg["root"])
        # requested_at makes each request its own operation: setting a value
        # back is a new change, never the replay of an older one.
        request = {"action": "capacity", "from": before, "to": after, "vm": vm, "requested_at": now()}
        directory = opdir("host_" + hashlib.sha256(json.dumps(request, sort_keys=True).encode()).hexdigest()[:32])
        directory.mkdir(mode=0o700)
        save(directory / "request.json", request)
        write_file(directory / "helper.py", HELPER_SOURCE)
        state(directory, state="planned", action="capacity", installed=current(), phases=phases("capacity"), **{"from": before, "to": after})
        submit(directory)
    return wait_for_operation(directory)


def apply_capacity(request):
    """Run by the operation, under the host's operation lock."""
    refuse_during_transition()
    cfgpath = ETC / "worker.json"
    old = cfgpath.read_bytes()
    cfg, profile, now_values = installed_capacity()
    before, after = request["from"], request["to"]
    if any(now_values[k] not in (before[k], after[k]) for k in before):
        raise ValueError("the host's capacity changed after this request; request the change again")
    details = {"previous": before}
    if after["max_active"] != now_values["max_active"]:
        details["vms_that_fit"] = check_max_active(after["max_active"], host_budget(cfg), request["vm"])
    if after["storage_mib"] != now_values["storage_mib"]:
        check_storage(after["storage_mib"], cfg["root"])
        try:
            run(ACTIVE / "agentcapsule-admin", "configure-host", "-host-id", profile["host_id"],
                "-storage-mib", after["storage_mib"], env=db_env(profile))
        except subprocess.CalledProcessError as error:
            raise ValueError("the platform refused the storage limit: the agents' volumes may already reserve more "
                             "(see the system journal)") from error
        profile["storage_mib"] = after["storage_mib"]
        save(STATE / "profile.json", profile)
    if after["max_active"] != now_values["max_active"]:
        cfg["max_active"] = after["max_active"]
        st = cfgpath.stat()
        def replace(raw):
            write_file(cfgpath, raw, stat.S_IMODE(st.st_mode), owner=(st.st_uid, st.st_gid))
        replace((json.dumps(cfg, sort_keys=True, indent=2) + "\n").encode())
        # The worker reads max_active when it starts, and reports it to the
        # platform's planner then (ReportDeploymentHost). Running VMs are
        # adopted again, as on any restart of the worker.
        try:
            restart_worker()
        except Exception:
            replace(old)
            run("systemctl", "restart", "agentcapsule-worker.service")
            raise
    # Also after a resumed operation whose worker had restarted already.
    if profile["max_active"] != after["max_active"]:
        profile["max_active"] = after["max_active"]
        save(STATE / "profile.json", profile)
    details.update(max_active=after["max_active"], storage_mib=after["storage_mib"])
    return details


def host_capacity(args):
    if args.sub == "show":
        return show_capacity(args)
    return set_capacity(args)
