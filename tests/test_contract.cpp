// Contract regressions.
//
// These cases drive the governance engine, the durable state and the control
// plane through a scripted adapter and a scripted executor. No compiler is
// needed, so every interleaving is placed exactly where it matters: in the middle
// of an execution, of a validation, or of a commit.

#include "crf_test.hpp"
#include "crf_test_env.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <functional>
#include <limits>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "ipc/service.hpp"

#if defined(_WIN32)
#  include <windows.h>
#endif

namespace {

using namespace crf;

constexpr const char* kSystemDirectory = "C:\\Windows\\System32\\";

/// What the scripted adapter and executor do at each point of a phase.
struct Script {
  std::function<void()> on_plan;
  std::function<void(const PhaseExecutionRequest&)> on_validate;
  std::function<void()> on_reprobe;
  /// Changes the report of an execution before the runtime sees it.
  std::function<void(const InvocationSpec&, const ProcessSpec&, ExecutionReport&)> on_execute;
  std::string tool = "cmd.exe";
  std::vector<std::string> arguments;
};

class ScriptedAdapter final : public CompilerAdapter {
 public:
  explicit ScriptedAdapter(std::shared_ptr<Script> script) : script_(std::move(script)) {}

  AdapterDescriptor describe() const override {
    AdapterDescriptor descriptor;
    descriptor.name = "scripted";
    descriptor.display_name = "scripted adapter";
    descriptor.version = "1";
    descriptor.family = ToolchainFamily::clang_cl;
    descriptor.evidence_class = EvidenceClass::real;
    return descriptor;
  }

  Result<ToolchainIdentity> probe_toolchain(const ToolchainProbeRequest&) const override {
    ToolchainIdentity identity;
    identity.family = ToolchainFamily::clang_cl;
    identity.display_name = "scripted";
    identity.version = "1";
    identity.evidence_class = EvidenceClass::real;
    identity.target_support = {Architecture::x64};
    const Result<FileIdentity> file =
        probe_file_identity(std::filesystem::path(kSystemDirectory + script_->tool), true);
    if (!file) return file.status();
    ComponentIdentity component;
    component.id = CompilerComponentId::from_value(1);
    component.generation = CompilerComponentGeneration::initial();
    component.kind = ComponentKind::host_cxx_compiler;
    component.name = "tool";
    component.file = file.value();
    component.evidence_class = EvidenceClass::real;
    identity.components.push_back(component);
    return identity;
  }

  Result<ToolchainIdentity> reprobe_toolchain(const ToolchainIdentity& previous,
                                              const ToolchainProbeRequest& request) const override {
    if (script_->on_reprobe) script_->on_reprobe();
    return CompilerAdapter::reprobe_toolchain(previous, request);
  }

  /// One compile phase per source and a link over all of them.
  Result<PhasePlan> build_plan(const PhasePlanRequest& request) const override {
    if (script_->on_plan) script_->on_plan();
    IdAllocator<CompilerPhaseId> ids;
    std::vector<PhaseNode> nodes;
    PhaseNode link;
    for (std::size_t i = 0; i < request.translation_unit_count; ++i) {
      PhaseNode compile;
      compile.id = ids.next();
      compile.kind = PhaseKind::codegen;
      compile.adapter_phase = "compile#" + std::to_string(i);
      link.depends_on.push_back(compile.id);
      nodes.push_back(compile);
    }
    link.id = ids.next();
    link.kind = PhaseKind::link;
    link.adapter_phase = "link";
    link.fan_in = true;
    link.required_inputs = link.depends_on.size();
    nodes.push_back(link);
    return PhasePlan::build(std::move(nodes));
  }

  Result<InvocationSpec> build_invocation(const PhaseExecutionRequest& request) const override {
    InvocationSpec spec;
    spec.executable = request.toolchain->components.front().file.canonical_path;
    spec.arguments = script_->arguments;
    const auto declare = [&](const char* name, const char* file, ObjectFormat format, bool required) {
      OutputBinding output;
      output.logical_name = name;
      output.path = request.workspace->outputs_directory() / file;
      output.expected_format = format;
      output.required = required;
      spec.expected_outputs.push_back(output);
    };
    if (request.kind == PhaseKind::link) {
      declare("image", "app.exe", ObjectFormat::coff_image, true);
      declare("map", "app.map", ObjectFormat::linker_map, false);
    } else {
      declare("object", "unit.obj", ObjectFormat::coff_object, true);
    }
    return spec;
  }

  Result<ValidationEvidence> validate_outputs(const OutputValidationRequest& request) const override {
    if (script_->on_validate) script_->on_validate(*request.context);
    ValidationEvidence evidence;
    evidence.accepted = true;
    evidence.state = ArtifactState::valid;
    evidence.checks.push_back("scripted");
    evidence.detail = "scripted validation";
    return evidence;
  }

 private:
  std::shared_ptr<Script> script_;
};

/// Writes the required outputs of every invocation without starting a process.
class ScriptedExecutor final : public PhaseExecutor {
 public:
  explicit ScriptedExecutor(std::shared_ptr<Script> script) : script_(std::move(script)) {}

  Result<ExecutionReport> execute(const InvocationSpec& invocation, const ProcessSpec& process,
                                  const Workspace& workspace, std::string_view) override {
    ExecutionReport report;
    report.executed = true;
    report.workspace_root = workspace.root;
    report.process.id = ProcessId::from_value(1);
    report.process.generation = ProcessGeneration::initial();
    report.process.invocation = Ref<InvocationId>{invocation.id, invocation.generation};
    report.process.termination = ProcessTermination::exited;
    for (const OutputBinding& binding : invocation.expected_outputs) {
      OutputDescriptor output;
      output.logical_name = binding.logical_name;
      output.path = binding.path;
      output.format = binding.expected_format;
      if (binding.required) {
        const std::string contents = "output of " + invocation.phase.id.to_string();
        if (!crftest::write_text(binding.path, contents)) {
          return Status(StatusCode::permission_denied, "output could not be written");
        }
        output.exists = true;
        output.size_bytes = contents.size();
        output.content = Digest::of(contents);
      }
      report.outputs.push_back(output);
    }
    if (script_->on_execute) script_->on_execute(invocation, process, report);
    return report;
  }
  VoidResult cancel(Ref<InvocationId>, std::string) override { return VoidResult{}; }
  std::string describe() const override { return "scripted executor"; }
  bool remote() const noexcept override { return false; }

 private:
  std::shared_ptr<Script> script_;
};

/// A runtime with the scripted adapter, in a directory of its own.
struct Rig {
  explicit Rig(const char* name) : root(crftest::test_root() / (std::string("contract-") + name)), tree(root) {
    std::error_code ec;
    std::filesystem::remove_all(root, ec);
    options.runtime_name = "rig";
    options.state_directory = root / "state";
    options.workspace_root = root / "work";
    options.register_builtin_adapters = false;
  }

  /// Start a runtime on the current options. An earlier one has to be gone.
  CRF_NODISCARD bool start() {
    Result<std::unique_ptr<Runtime>> created = Runtime::create(options);
    refusal = created ? Status{} : created.status();
    if (!created) return false;
    runtime = std::move(created.value());
    runtime->adapters().add(std::make_shared<const ScriptedAdapter>(script));
    runtime->set_executor(std::make_shared<ScriptedExecutor>(script));
    return true;
  }
  CRF_NODISCARD bool restart() {
    runtime.reset();
    return start();
  }
  /// Continue from what is on disk at this moment, like after a crash: the
  /// running instance does not get to shut down on this state.
  void copy_state_to(Rig& other) const {
    std::error_code ec;
    std::filesystem::create_directories(other.options.state_directory, ec);
    std::filesystem::copy_file(journal(), other.journal(),
                               std::filesystem::copy_options::overwrite_existing, ec);
    other.options.workspace_root = options.workspace_root;
  }

  CRF_NODISCARD std::filesystem::path journal() const {
    return options.state_directory / "rig.crfjournal";
  }

  CRF_NODISCARD CompileRequest request(std::size_t units = 1) {
    CompileRequest out;
    out.toolchain_family = ToolchainFamily::clang_cl;
    for (std::size_t i = 0; i < units; ++i) {
      const std::filesystem::path source =
          root / "src" / ("unit" + std::to_string(sources++) + ".cpp");
      (void)crftest::write_text(source, "int unit;\n");
      out.sources.push_back(source);
    }
    return out;
  }

  CRF_NODISCARD Result<Ref<CompilerSessionId>> create(const CompileRequest& what) {
    if (runtime->toolchains().size() == 0) {
      const Result<Ref<ToolchainId>> found = runtime->discover_toolchain(ToolchainFamily::clang_cl);
      if (!found) return found.status();
    }
    return runtime->create_session(what);
  }
  CRF_NODISCARD CompilerSessionId create(std::size_t units = 1) {
    const Result<Ref<CompilerSessionId>> created = create(request(units));
    return created ? created.value().id : CompilerSessionId{};
  }

  CRF_NODISCARD CompilerSession session(CompilerSessionId id) const {
    const std::optional<CompilerSession> found = runtime->find_session(id);
    return found.has_value() ? *found : CompilerSession{};
  }
  CRF_NODISCARD CompilerPhaseId phase_id(CompilerSessionId id, std::size_t index) const {
    return session(id).plan.topological_order().at(index);
  }
  CRF_NODISCARD PhaseRecord phase(CompilerSessionId id, std::size_t index) const {
    return session(id).phases.at(phase_id(id, index).value());
  }
  /// Say why a phase was not committed; a bare status does not tell.
  static void explain(const Result<PhaseRunReport>& report) {
    if (report && report.value().committed()) return;
    std::printf("  phase not committed: %s\n",
                report ? report.value().detail.c_str() : report.status().to_string().c_str());
  }
  CRF_NODISCARD StatusCode run(CompilerSessionId id, std::size_t index) {
    const Result<PhaseRunReport> report = runtime->run_phase(id, phase_id(id, index));
    explain(report);
    return report ? report.value().status : report.code();
  }
  CRF_NODISCARD bool clean_audit() const {
    const Result<AuditReport> report = runtime->audit();
    if (report && !report.value().zero_violations()) std::printf("%s", report.value().render().c_str());
    return report && report.value().zero_violations();
  }

  std::filesystem::path root;
  crftest::ScopedTree tree;
  std::shared_ptr<Script> script = std::make_shared<Script>();
  RuntimeOptions options;
  Status refusal;
  std::unique_ptr<Runtime> runtime;
  int sources = 0;
};

/// Holds an exclusive lock on a byte range, so that reads and writes of it fail.
class RangeLock {
 public:
  RangeLock(const std::filesystem::path& path, std::uint64_t offset, std::uint64_t length)
      : offset_(offset), length_(length) {
    file_ = ::CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                          OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file_ == INVALID_HANDLE_VALUE) return;
    OVERLAPPED at = position();
    held_ = ::LockFileEx(file_, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0,
                         static_cast<DWORD>(length_), static_cast<DWORD>(length_ >> 32), &at) != 0;
  }
  ~RangeLock() { release(); }
  RangeLock(const RangeLock&) = delete;
  RangeLock& operator=(const RangeLock&) = delete;

  void release() {
    if (file_ == INVALID_HANDLE_VALUE) return;
    if (held_) {
      OVERLAPPED at = position();
      ::UnlockFileEx(file_, 0, static_cast<DWORD>(length_), static_cast<DWORD>(length_ >> 32), &at);
    }
    ::CloseHandle(file_);
    file_ = INVALID_HANDLE_VALUE;
  }
  CRF_NODISCARD bool held() const { return held_; }

 private:
  CRF_NODISCARD OVERLAPPED position() const {
    OVERLAPPED at{};
    at.Offset = static_cast<DWORD>(offset_);
    at.OffsetHigh = static_cast<DWORD>(offset_ >> 32);
    return at;
  }
  std::uint64_t offset_;
  std::uint64_t length_;
  HANDLE file_ = INVALID_HANDLE_VALUE;
  bool held_ = false;
};

constexpr std::uint64_t kWholeFile = 1ull << 40;

struct StoreRig {
  explicit StoreRig(const char* name)
      : root(crftest::test_root() / (std::string("contract-store-") + name)), tree(root) {
    std::error_code ec;
    std::filesystem::remove_all(root, ec);
    options.directory = root;
    options.name = "store";
  }
  CRF_NODISCARD std::filesystem::path journal() const { return root / "store.crfjournal"; }

  std::filesystem::path root;
  crftest::ScopedTree tree;
  PersistenceOptions options;
};

CRF_NODISCARD std::uintmax_t size_of(const std::filesystem::path& path) {
  std::error_code ec;
  const std::uintmax_t size = std::filesystem::file_size(path, ec);
  return ec ? 0 : size;
}

CRF_NODISCARD ProcessSpec ping(int seconds) {
  ProcessSpec spec;
  spec.executable = std::string(kSystemDirectory) + "PING.EXE";
  spec.arguments = {"-n", std::to_string(seconds + 1), "127.0.0.1"};
  return spec;
}

CRF_NODISCARD bool wait_until(const std::function<bool()>& condition) {
  for (int i = 0; i < 6000; ++i) {
    if (condition()) return true;
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  return condition();
}

}  // namespace

// ---------------------------------------------------------------------------
// Durable state.
// ---------------------------------------------------------------------------

CRF_TEST(contract_unreadable_journal_is_refused_and_left_alone) {
  StoreRig rig("unreadable");
  {
    const Result<std::unique_ptr<PersistenceStore>> store = PersistenceStore::open(rig.options);
    CRF_REQUIRE_OK(store);
    for (int i = 0; i < 40; ++i) {
      CRF_REQUIRE_OK(store.value()->append(RecordKind::phase_committed, std::string(1000, 'x')));
    }
  }
  const std::uintmax_t before = size_of(rig.journal());
  {
    RangeLock lock(rig.journal(), 20000, 1000);
    CRF_REQUIRE(lock.held());
    const Result<std::unique_ptr<PersistenceStore>> store = PersistenceStore::open(rig.options);
    CRF_EXPECT(!store.has_value());
  }
  CRF_EXPECT_EQ(size_of(rig.journal()), before);
}

CRF_TEST(contract_interrupted_journal_creation_is_completed) {
  StoreRig rig("creation");
  CRF_REQUIRE(PersistenceStore::open(rig.options).has_value());
  std::error_code ec;
  std::filesystem::resize_file(rig.journal(), 20, ec);
  CRF_REQUIRE(!ec);
  {
    const Result<std::unique_ptr<PersistenceStore>> store = PersistenceStore::open(rig.options);
    CRF_REQUIRE_OK(store);
    CRF_REQUIRE_OK(store.value()->append(RecordKind::phase_committed, "kept"));
  }
  const Result<std::unique_ptr<PersistenceStore>> store = PersistenceStore::open(rig.options);
  CRF_REQUIRE_OK(store);
  const Result<DurableState> state = store.value()->load();
  CRF_REQUIRE_OK(state);
  CRF_EXPECT_EQ(state.value().records.size(), static_cast<std::size_t>(1));
}

CRF_TEST(contract_failed_append_leaves_no_fragment) {
  StoreRig rig("fragment");
  {
    const Result<std::unique_ptr<PersistenceStore>> store = PersistenceStore::open(rig.options);
    CRF_REQUIRE_OK(store);
    CRF_REQUIRE_OK(store.value()->append(RecordKind::phase_committed, "first"));
    {
      // The first megabyte of the record can be written, the second cannot.
      RangeLock lock(rig.journal(), 3u << 19, kWholeFile);
      CRF_REQUIRE(lock.held());
      CRF_EXPECT(!store.value()->append(RecordKind::phase_committed, std::string(2u << 20, 'x')));
    }
    CRF_REQUIRE_OK(store.value()->append(RecordKind::phase_committed, "second"));
  }
  const Result<std::unique_ptr<PersistenceStore>> store = PersistenceStore::open(rig.options);
  CRF_REQUIRE_OK(store);
  const Result<DurableState> state = store.value()->load();
  CRF_REQUIRE_OK(state);
  CRF_REQUIRE(state.value().records.size() == 2);
  CRF_EXPECT_EQ(state.value().records.back().payload, std::string("second"));
}

CRF_TEST(contract_journal_never_exceeds_the_record_ceiling_it_is_read_with) {
  StoreRig rig("records");
  rig.options.max_records_per_load = 3;
  {
    const Result<std::unique_ptr<PersistenceStore>> store = PersistenceStore::open(rig.options);
    CRF_REQUIRE_OK(store);
    for (int i = 0; i < 6; ++i) {
      const Result<std::uint64_t> appended = store.value()->append(RecordKind::phase_committed, "x");
      CRF_EXPECT_EQ(appended.has_value(), i < 3);
    }
  }
  CRF_EXPECT_OK(PersistenceStore::open(rig.options));
}

CRF_TEST(contract_snapshot_may_be_larger_than_one_record) {
  StoreRig rig("snapshot");
  const Result<std::unique_ptr<PersistenceStore>> store = PersistenceStore::open(rig.options);
  CRF_REQUIRE_OK(store);
  const std::string payload(5u << 20, 's');
  CRF_REQUIRE_OK(store.value()->write_snapshot(payload, 1));
  const Result<std::optional<std::string>> read_back = store.value()->read_snapshot();
  CRF_REQUIRE_OK(read_back);
  CRF_EXPECT(read_back.value().has_value() && read_back.value().value() == payload);
}

CRF_TEST(contract_full_journal_is_rotated_instead_of_ending_the_service) {
  Rig rig("rotation");
  rig.options.persistence.max_journal_bytes = 256u * 1024u;
  CRF_REQUIRE(rig.start());
  CompilerSessionId last;
  for (int i = 0; i < 25; ++i) {
    const CompilerSessionId id = rig.create();
    CRF_REQUIRE(id.present());
    CRF_REQUIRE_OK(rig.runtime->run_session(id));
    if (last.present()) CRF_REQUIRE_OK(rig.runtime->retire_session(last, "done"));
    last = id;
  }
  const std::uint64_t epoch = rig.runtime->epoch();
  CRF_REQUIRE(rig.restart());
  CRF_EXPECT_EQ(rig.runtime->epoch(), epoch + 1);
  CRF_EXPECT(rig.session(last).state == SessionState::committed);
  CRF_EXPECT_EQ(rig.runtime->list_sessions().size(), static_cast<std::size_t>(25));
}

CRF_TEST(contract_snapshot_makes_room_in_the_journal) {
  Rig rig("compaction");
  CRF_REQUIRE(rig.start());
  const CompilerSessionId id = rig.create();
  CRF_REQUIRE_OK(rig.runtime->run_session(id));
  const std::uintmax_t before = size_of(rig.journal());
  CRF_REQUIRE_OK(rig.runtime->snapshot());
  CRF_EXPECT(size_of(rig.journal()) < before);
  CRF_REQUIRE(rig.restart());
  CRF_EXPECT(rig.session(id).state == SessionState::committed);
}

CRF_TEST(contract_long_reason_survives_a_restart) {
  Rig rig("reason");
  CRF_REQUIRE(rig.start());
  const CompilerSessionId id = rig.create();
  const std::string reason(20000, 'r');
  CRF_REQUIRE_OK(rig.runtime->cancel_phase(id, rig.phase_id(id, 0), reason));
  CRF_REQUIRE(rig.restart());
  CRF_EXPECT(rig.phase(id, 0).state == PhaseState::cancelled);
  CRF_EXPECT_EQ(rig.phase(id, 0).last_detail, reason);
}

CRF_TEST(contract_unlimited_policy_survives_a_restart) {
  Rig rig("policy");
  CRF_REQUIRE(rig.start());
  CompileRequest request = rig.request();
  request.policy.max_diagnostic_entries = std::numeric_limits<std::size_t>::max();
  request.target.cpu = std::string(300, 'c');
  const Result<Ref<CompilerSessionId>> created = rig.create(request);
  CRF_REQUIRE_OK(created);
  CRF_EXPECT(rig.restart());
}

CRF_TEST(contract_noisy_compiler_does_not_block_its_session) {
  Rig rig("noise");
  rig.script->on_execute = [](const InvocationSpec&, const ProcessSpec&, ExecutionReport& report) {
    Diagnostic warning;
    warning.severity = DiagnosticSeverity::warning;
    warning.message = std::string(1500, 'w');
    warning.raw = warning.message;
    report.diagnostics.assign(DiagnosticSet::kMaxEntries, warning);
  };
  CRF_REQUIRE(rig.start());
  const CompilerSessionId id = rig.create();
  CRF_EXPECT_EQ(rig.run(id, 0), StatusCode::ok);
  CRF_REQUIRE(rig.restart());
  CRF_REQUIRE(rig.phase(id, 0).committed());
  const DiagnosticSet* set = rig.runtime->diagnostics().find(rig.phase(id, 0).diagnostics.id);
  CRF_REQUIRE(set != nullptr);
  CRF_EXPECT(set->truncated);
  CRF_EXPECT_EQ(set->warning_count, static_cast<std::uint32_t>(DiagnosticSet::kMaxEntries));
}

CRF_TEST(contract_undecodable_session_record_is_refused) {
  Rig rig("undecodable");
  CRF_REQUIRE(rig.start());
  (void)rig.create();
  rig.runtime.reset();
  {
    PersistenceOptions options;
    options.directory = rig.options.state_directory;
    options.name = "rig";
    const Result<std::unique_ptr<PersistenceStore>> store = PersistenceStore::open(options);
    CRF_REQUIRE_OK(store);
    CRF_REQUIRE_OK(store.value()->append(RecordKind::session_state_changed, "not a session"));
  }
  const std::uintmax_t before = size_of(rig.journal());
  CRF_EXPECT(!rig.start());
  CRF_EXPECT_EQ(rig.refusal.code(), StatusCode::persistence_corrupt);
  CRF_EXPECT_EQ(size_of(rig.journal()), before);
}

// ---------------------------------------------------------------------------
// Restart.
// ---------------------------------------------------------------------------

CRF_TEST(contract_restart_does_not_hand_out_identities_again) {
  Rig rig("identities");
  CRF_REQUIRE(rig.start());
  const CompilerSessionId first = rig.create();
  CRF_REQUIRE_OK(rig.runtime->run_session(first));
  const PhaseRecord committed = rig.phase(first, 0);
  CRF_REQUIRE(committed.outputs.size() == 1);
  CRF_REQUIRE(rig.restart());
  const CompilerSessionId second = rig.create();
  CRF_EXPECT(rig.phase_id(second, 0) != committed.id);
  CRF_EXPECT_EQ(rig.run(second, 0), StatusCode::ok);
  CRF_EXPECT(rig.phase(second, 0).commit != committed.commit);
  CRF_EXPECT(rig.phase(second, 0).lease.id != committed.lease.id);
  // Withdrawing the new session must not touch the old one.
  CRF_REQUIRE_OK(rig.runtime->cancel_phase(second, rig.phase_id(second, 1), "not needed"));
  CRF_REQUIRE_OK(rig.runtime->retire_session(second, "not needed"));
  const IntermediateArtifact* output = rig.runtime->artifacts().find(committed.outputs.front().id);
  CRF_REQUIRE(output != nullptr);
  CRF_EXPECT(output->authority == AuthorityState::authoritative);
}

CRF_TEST(contract_stale_environment_stays_stale_after_a_restart) {
  Rig rig("environment");
  CRF_REQUIRE(rig.start());
  const CompilerSessionId id = rig.create(2);
  rig.script->on_execute = [&](const InvocationSpec&, const ProcessSpec&, ExecutionReport&) {
    const EnvironmentId environment = rig.session(id).environment.id;
    EnvironmentSpec spec = rig.runtime->environments().find(environment)->spec;
    spec.set_variable("CRF_MOVED", "1");
    (void)rig.runtime->environments().revise(environment, spec);
  };
  CRF_EXPECT_EQ(rig.run(id, 0), StatusCode::stale_environment_generation);
  rig.script->on_execute = nullptr;
  CRF_EXPECT_EQ(rig.run(id, 1), StatusCode::stale_environment_generation);
  CRF_REQUIRE(rig.restart());
  CRF_REQUIRE_OK(rig.runtime->apply_recovery(id));
  CRF_EXPECT_EQ(rig.run(id, 1), StatusCode::stale_environment_generation);
}

CRF_TEST(contract_retired_toolchain_generation_stays_retired_after_a_crash) {
  Rig rig("toolchain");
  Rig after("toolchain-after");
  after.script = rig.script;
  CRF_REQUIRE(rig.start());
  const CompilerSessionId id = rig.create();
  CRF_REQUIRE_OK(rig.runtime->invalidate_toolchain(rig.session(id).toolchain.id, "retired"));
  rig.copy_state_to(after);
  CRF_REQUIRE(after.start());
  CRF_REQUIRE_OK(after.runtime->apply_recovery(id));
  CRF_EXPECT_EQ(after.run(id, 0), StatusCode::stale_toolchain_generation);
}

CRF_TEST(contract_run_session_does_not_bypass_recovery) {
  Rig rig("bypass");
  CRF_REQUIRE(rig.start());
  const CompilerSessionId id = rig.create();
  CRF_REQUIRE(rig.restart());
  const Result<CompileOutcome> refused = rig.runtime->run_session(id);
  CRF_EXPECT_CODE(refused, StatusCode::session_not_active);
  CRF_EXPECT(rig.session(id).state == SessionState::recovering);
  CRF_REQUIRE_OK(rig.runtime->apply_recovery(id));
  CRF_REQUIRE_OK(rig.runtime->run_session(id));
  CRF_EXPECT(rig.session(id).state == SessionState::committed);
}

CRF_TEST(contract_cancelled_session_is_not_revived) {
  Rig rig("cancelled");
  CRF_REQUIRE(rig.start());
  const CompilerSessionId id = rig.create();
  CRF_REQUIRE_OK(rig.runtime->cancel_session(id, "operator"));
  CRF_EXPECT(!rig.runtime->run_session(id));
  CRF_EXPECT(rig.session(id).state == SessionState::cancelled);
  CRF_REQUIRE(rig.restart());
  CRF_EXPECT(rig.session(id).state == SessionState::cancelled);
  CRF_EXPECT(!rig.runtime->apply_recovery(id));
  CRF_EXPECT(rig.session(id).state == SessionState::cancelled);
}

CRF_TEST(contract_interrupted_phase_is_restarted_by_recovery) {
  Rig rig("interrupted");
  Rig after("interrupted-after");
  CRF_REQUIRE(rig.start());
  const CompilerSessionId id = rig.create();
  rig.script->on_execute = [&](const InvocationSpec&, const ProcessSpec&, ExecutionReport&) {
    rig.copy_state_to(after);
  };
  CRF_REQUIRE(rig.run(id, 0) == StatusCode::ok);
  CRF_REQUIRE(after.start());
  const PhaseRecord fenced = after.phase(id, 0);
  CRF_EXPECT(fenced.state == PhaseState::fenced);
  CRF_REQUIRE_OK(after.runtime->apply_recovery(id));
  CRF_EXPECT(after.clean_audit());
  CRF_REQUIRE_OK(after.runtime->run_session(id));
  CRF_EXPECT(after.session(id).state == SessionState::committed);
  CRF_EXPECT(after.phase(id, 0).generation > fenced.generation);
  CRF_EXPECT(after.clean_audit());
}

CRF_TEST(contract_recovery_continues_behind_an_intact_committed_phase) {
  Rig rig("boundary");
  CRF_REQUIRE(rig.start());
  const CompilerSessionId id = rig.create();
  CRF_REQUIRE(rig.run(id, 0) == StatusCode::ok);
  CRF_REQUIRE(rig.restart());
  const Result<RecoveryPlan> plan = rig.runtime->plan_recovery(id);
  CRF_REQUIRE_OK(plan);
  CRF_REQUIRE(!plan.value().steps.empty());
  CRF_EXPECT_EQ(plan.value().steps.back().phase, rig.phase_id(id, 1));
  CRF_EXPECT(plan.value().steps.back().outcome == RecoveryOutcome::restart_phase);
}

CRF_TEST(contract_output_that_changed_during_downtime_is_rebuilt) {
  Rig rig("downtime");
  CRF_REQUIRE(rig.start());
  const CompilerSessionId id = rig.create();
  CRF_REQUIRE(rig.run(id, 0) == StatusCode::ok);
  const PhaseRecord before = rig.phase(id, 0);
  const std::filesystem::path object =
      rig.runtime->artifacts().find(before.outputs.front().id)->path;
  rig.runtime.reset();
  CRF_REQUIRE(crftest::write_text(object, "something else"));
  CRF_REQUIRE(rig.start());
  CRF_REQUIRE_OK(rig.runtime->apply_recovery(id));
  CRF_EXPECT(!rig.phase(id, 0).committed());
  CRF_REQUIRE_OK(rig.runtime->run_session(id));
  CRF_EXPECT(rig.session(id).state == SessionState::committed);
  CRF_EXPECT(rig.phase(id, 0).generation > before.generation);
  CRF_EXPECT(rig.clean_audit());
}

CRF_TEST(contract_restored_session_does_not_name_processes_of_this_runtime) {
  Rig rig("processes");
  CRF_REQUIRE(rig.start());
  const CompilerSessionId id = rig.create();
  CRF_REQUIRE(rig.run(id, 0) == StatusCode::ok);
  CRF_REQUIRE(rig.restart());
  const Result<std::shared_ptr<ProcessHandle>> stranger = rig.runtime->processes().spawn(
      ping(600), Ref<InvocationId>{InvocationId::from_value(900), InvocationGeneration::initial()});
  CRF_REQUIRE_OK(stranger);
  CRF_REQUIRE_OK(rig.runtime->retire_session(id, "done"));
  // The first termination gives the reason, whenever the process ends.
  (void)stranger.value()->terminate("test finished");
  const Result<ProcessOutcome> outcome = stranger.value()->wait();
  CRF_REQUIRE_OK(outcome);
  CRF_EXPECT_EQ(outcome.value().status.message(), std::string("test finished"));
}

// ---------------------------------------------------------------------------
// Commit and authority.
// ---------------------------------------------------------------------------

CRF_TEST(contract_changed_intermediate_is_not_consumed) {
  Rig rig("consumed");
  CRF_REQUIRE(rig.start());
  const CompilerSessionId id = rig.create();
  CRF_REQUIRE(rig.run(id, 0) == StatusCode::ok);
  const IntermediateArtifactId object = rig.phase(id, 0).outputs.front().id;
  CRF_REQUIRE(crftest::write_text(rig.runtime->artifacts().find(object)->path, "tampered"));
  CRF_EXPECT_EQ(rig.run(id, 1), StatusCode::fan_in_inconsistent);
  CRF_EXPECT(rig.runtime->artifacts().find(object)->state == ArtifactState::corrupt);
  CRF_EXPECT(!rig.phase(id, 1).committed());
}

CRF_TEST(contract_source_that_changes_during_a_compile_refuses_the_commit) {
  Rig rig("source");
  CRF_REQUIRE(rig.start());
  const CompileRequest request = rig.request();
  const Result<Ref<CompilerSessionId>> created = rig.create(request);
  CRF_REQUIRE_OK(created);
  rig.script->on_execute = [&](const InvocationSpec&, const ProcessSpec&, ExecutionReport&) {
    (void)crftest::write_text(request.sources.front(), "int other;\n");
  };
  CRF_EXPECT_EQ(rig.run(created.value().id, 0), StatusCode::stale_source_generation);
  CRF_EXPECT(rig.phase(created.value().id, 0).state == PhaseState::fenced);
}

CRF_TEST(contract_undeclared_output_is_refused) {
  Rig rig("undeclared");
  CRF_REQUIRE(rig.start());
  const CompilerSessionId id = rig.create();
  const std::filesystem::path elsewhere = rig.root / "elsewhere.obj";
  CRF_REQUIRE(crftest::write_text(elsewhere, "foreign"));
  rig.script->on_execute = [&](const InvocationSpec&, const ProcessSpec&, ExecutionReport& report) {
    report.outputs.front().path = elsewhere;
    report.outputs.front().content = Digest::of("foreign");
  };
  CRF_EXPECT_EQ(rig.run(id, 0), StatusCode::output_validation_failed);
  CRF_EXPECT(!rig.phase(id, 0).committed());
}

CRF_TEST(contract_reported_digest_has_to_match_the_file) {
  Rig rig("digest");
  CRF_REQUIRE(rig.start());
  const CompilerSessionId id = rig.create();
  rig.script->on_execute = [](const InvocationSpec&, const ProcessSpec&, ExecutionReport& report) {
    report.outputs.front().content = Digest::of("not what was written");
  };
  CRF_EXPECT_EQ(rig.run(id, 0), StatusCode::output_corrupt);
  CRF_EXPECT(!rig.phase(id, 0).committed());
}

CRF_TEST(contract_optional_output_that_is_missing_is_no_artifact) {
  Rig rig("optional");
  CRF_REQUIRE(rig.start());
  const CompilerSessionId id = rig.create();
  CRF_REQUIRE_OK(rig.runtime->run_session(id));
  CRF_EXPECT(rig.session(id).state == SessionState::committed);
  for (const IntermediateArtifact& artifact : rig.runtime->artifacts().list()) {
    if (artifact.authority != AuthorityState::authoritative) continue;
    CRF_EXPECT(std::filesystem::exists(artifact.path));
  }
}

CRF_TEST(contract_late_report_does_not_change_a_committed_phase) {
  Rig rig("late");
  CRF_REQUIRE(rig.start());
  const CompilerSessionId id = rig.create();
  CRF_REQUIRE(rig.run(id, 0) == StatusCode::ok);
  const PhaseRecord before = rig.phase(id, 0);
  OutputDescriptor other;
  other.logical_name = "object";
  other.path = rig.root / "late.obj";
  other.content = Digest::of("late");
  other.exists = true;
  ProcessOutcome process;
  process.termination = ProcessTermination::exited;
  const Result<PhaseRunReport> late = rig.runtime->report_output(
      id, before.id, before.generation, before.active_invocation, {other}, process);
  CRF_EXPECT_CODE(late, StatusCode::divergent_completion);
  const PhaseRecord after = rig.phase(id, 0);
  CRF_EXPECT_EQ(after.outputs.size(), before.outputs.size());
  CRF_EXPECT_EQ(after.committed_output_digest, before.committed_output_digest);
}

CRF_TEST(contract_cancellation_during_validation_is_final) {
  Rig rig("validation");
  CRF_REQUIRE(rig.start());
  const CompilerSessionId id = rig.create();
  rig.script->on_validate = [&](const PhaseExecutionRequest& request) {
    (void)rig.runtime->cancel_phase(id, request.phase.id, "cancelled while validating");
  };
  CRF_EXPECT(rig.run(id, 0) != StatusCode::ok);
  CRF_EXPECT(rig.phase(id, 0).state == PhaseState::cancelled);
  for (const Ref<IntermediateArtifactId>& output : rig.phase(id, 0).outputs) {
    CRF_EXPECT(rig.runtime->artifacts().find(output.id)->state != ArtifactState::valid);
  }
}

CRF_TEST(contract_commit_that_cannot_be_saved_is_taken_back) {
  Rig rig("unsaved");
  CRF_REQUIRE(rig.start());
  const CompilerSessionId id = rig.create();
  std::unique_ptr<RangeLock> lock;
  rig.script->on_reprobe = [&]() {
    lock = std::make_unique<RangeLock>(rig.journal(), size_of(rig.journal()), kWholeFile);
  };
  CRF_EXPECT(rig.run(id, 0) != StatusCode::ok);
  rig.script->on_reprobe = nullptr;
  CRF_REQUIRE(lock != nullptr && lock->held());
  const PhaseRecord phase = rig.phase(id, 0);
  CRF_EXPECT(!phase.committed());
  CRF_REQUIRE(phase.outputs.size() == 1);
  const IntermediateArtifact* output = rig.runtime->artifacts().find(phase.outputs.front().id);
  CRF_EXPECT(output->authority != AuthorityState::authoritative);
  CRF_EXPECT(!output->provenance.present());
  // The same completion commits once the state can be saved again.
  lock->release();
  const Result<PhaseRunReport> committed =
      rig.runtime->commit_phase(id, phase.id, phase.generation, phase.active_invocation);
  CRF_REQUIRE_OK(committed);
  CRF_EXPECT(committed.value().committed());
}

CRF_TEST(contract_reservation_that_cannot_be_saved_is_released) {
  Rig rig("reservation");
  CRF_REQUIRE(rig.start());
  const CompilerSessionId id = rig.create();
  {
    RangeLock lock(rig.journal(), size_of(rig.journal()), kWholeFile);
    CRF_REQUIRE(lock.held());
    CRF_EXPECT(rig.run(id, 0) != StatusCode::ok);
  }
  CRF_EXPECT_EQ(rig.run(id, 0), StatusCode::ok);
}

CRF_TEST(contract_second_driver_does_not_fail_a_running_session) {
  Rig rig("driver");
  CRF_REQUIRE(rig.start());
  const CompilerSessionId id = rig.create();
  bool asked = false;
  rig.script->on_execute = [&](const InvocationSpec&, const ProcessSpec&, ExecutionReport&) {
    if (asked) return;
    asked = true;
    (void)rig.runtime->run_session(id);
  };
  CRF_REQUIRE_OK(rig.runtime->run_session(id));
  CRF_EXPECT(asked);
  CRF_EXPECT(rig.session(id).state == SessionState::committed);
}

CRF_TEST(contract_retry_leaves_no_lease_and_no_failed_output_behind) {
  Rig rig("retry");
  CRF_REQUIRE(rig.start());
  const CompilerSessionId id = rig.create();
  rig.script->on_execute = [](const InvocationSpec&, const ProcessSpec&, ExecutionReport& report) {
    report.process.termination = ProcessTermination::crashed;
    report.process.exit_code = 0xC0000005u;
    report.status = StatusCode::process_crashed;
  };
  CRF_EXPECT_EQ(rig.run(id, 0), StatusCode::process_crashed);
  // The second attempt produces an output that is refused.
  rig.script->on_execute = [](const InvocationSpec& invocation, const ProcessSpec&,
                              ExecutionReport&) {
    (void)crftest::write_text(invocation.expected_outputs.front().path, "torn");
  };
  CRF_REQUIRE_OK(rig.runtime->retry_phase(id, rig.phase_id(id, 0)));
  CRF_EXPECT(!rig.phase(id, 0).committed());
  rig.script->on_execute = nullptr;
  const PhaseRecord failed = rig.phase(id, 0);
  CRF_REQUIRE_OK(rig.runtime->fail_phase(id, failed.id, failed.generation,
                                         FailureClass::process_interrupted,
                                         StatusCode::process_cancelled, "operator allows a retry"));
  CRF_REQUIRE_OK(rig.runtime->retry_phase(id, failed.id));
  CRF_REQUIRE_OK(rig.runtime->run_session(id));
  const CompilerSession session = rig.session(id);
  CRF_REQUIRE(session.state == SessionState::committed);
  CRF_EXPECT(rig.clean_audit());
  CRF_EXPECT(session.candidate.provenance.present());
  for (const Ref<IntermediateArtifactId>& ancestor : session.candidate.lineage) {
    CRF_EXPECT(rig.runtime->artifacts().find(ancestor.id)->authority ==
               AuthorityState::authoritative);
  }
}

CRF_TEST(contract_failed_session_can_be_recovered_and_retried) {
  Rig rig("failed");
  CRF_REQUIRE(rig.start());
  const CompilerSessionId id = rig.create();
  rig.script->on_execute = [](const InvocationSpec&, const ProcessSpec&, ExecutionReport& report) {
    report.process.termination = ProcessTermination::crashed;
    report.status = StatusCode::process_crashed;
  };
  (void)rig.runtime->run_session(id);
  CRF_EXPECT(rig.session(id).state == SessionState::failed);
  rig.script->on_execute = nullptr;
  CRF_REQUIRE_OK(rig.runtime->apply_recovery(id));
  const Result<PhaseRunReport> retried = rig.runtime->retry_phase(id, rig.phase_id(id, 0));
  CRF_REQUIRE_OK(retried);
  Rig::explain(retried);
  CRF_EXPECT(retried.value().committed());
}

CRF_TEST(contract_cancel_of_an_unknown_session_does_not_hit_the_next_one) {
  Rig rig("flag");
  CRF_REQUIRE(rig.start());
  CRF_EXPECT(!rig.runtime->cancel_session(CompilerSessionId::from_value(1), "nobody"));
  const CompilerSessionId id = rig.create();
  CRF_REQUIRE(id == CompilerSessionId::from_value(1));
  CRF_EXPECT(!rig.runtime->session_cancel_flag(id)->load());
}

CRF_TEST(contract_committed_session_cannot_be_cancelled) {
  Rig rig("final");
  CRF_REQUIRE(rig.start());
  const CompilerSessionId id = rig.create();
  CRF_REQUIRE_OK(rig.runtime->run_session(id));
  CRF_EXPECT(!rig.runtime->cancel_session(id, "too late"));
  CRF_EXPECT(rig.session(id).state == SessionState::committed);
  const Result<CompileOutcome> again = rig.runtime->run_session(id);
  CRF_REQUIRE_OK(again);
  CRF_EXPECT(!again.value().candidate.path.empty());
  CRF_EXPECT(rig.session(id).state == SessionState::committed);
}

CRF_TEST(contract_retiring_a_session_leaves_the_others_alone) {
  Rig rig("retire");
  CRF_REQUIRE(rig.start());
  const CompilerSessionId kept = rig.create();
  const CompilerSessionId gone = rig.create();
  CRF_REQUIRE(rig.run(kept, 0) == StatusCode::ok);
  CRF_REQUIRE(rig.run(gone, 0) == StatusCode::ok);
  CRF_REQUIRE_OK(rig.runtime->retire_session(gone, "done"));
  CRF_EXPECT(rig.clean_audit());
  CRF_REQUIRE_OK(rig.runtime->run_session(kept));
  CRF_EXPECT(rig.session(kept).state == SessionState::committed);
}

CRF_TEST(contract_shutdown_keeps_the_files_of_durable_commits) {
  Rig rig("files");
  CRF_REQUIRE(rig.start());
  const CompilerSessionId id = rig.create();
  const Result<CompileOutcome> outcome = rig.runtime->run_session(id);
  CRF_REQUIRE_OK(outcome);
  CRF_REQUIRE_OK(rig.runtime->shutdown());
  CRF_EXPECT(std::filesystem::exists(outcome.value().candidate.path));
}

CRF_TEST(contract_shutdown_reports_a_state_that_was_not_saved) {
  Rig rig("stop");
  CRF_REQUIRE(rig.start());
  (void)rig.create();
  RangeLock lock(rig.journal(), size_of(rig.journal()), kWholeFile);
  CRF_REQUIRE(lock.held());
  CRF_EXPECT(!rig.runtime->shutdown());
}

CRF_TEST(contract_retired_sessions_make_room_for_new_ones) {
  Rig rig("ceiling");
  rig.options.max_sessions = 2;
  CRF_REQUIRE(rig.start());
  const CompilerSessionId first = rig.create();
  const CompilerSessionId second = rig.create();
  CRF_EXPECT(!rig.create().present());
  CRF_REQUIRE_OK(rig.runtime->retire_session(first, "done"));
  CRF_EXPECT(rig.create().present());
  CRF_EXPECT(rig.runtime->find_session(second).has_value());
}

CRF_TEST(contract_inline_sources_with_one_name_keep_their_contents) {
  Rig rig("inline");
  CRF_REQUIRE(rig.start());
  CompileRequest request;
  request.toolchain_family = ToolchainFamily::clang_cl;
  request.inline_sources = {{"a/unit.cpp", "int a;\n"}, {"b/unit.cpp", "int b;\n"}};
  const Result<Ref<CompilerSessionId>> created = rig.create(request);
  CRF_REQUIRE_OK(created);
  const CompilerSession session = rig.session(created.value().id);
  CRF_REQUIRE(session.sources.size() == 2);
  for (const Ref<SourceId>& reference : session.sources) {
    const SourceUnit* unit = rig.runtime->sources().find(reference.id);
    CRF_REQUIRE(unit != nullptr);
    CRF_EXPECT(rig.runtime->sources().verify_unchanged(*unit));
  }
}

CRF_TEST(contract_scratch_directories_of_two_runtimes_are_apart) {
  Rig one("scratch one");
  Rig two("scratch two");
  std::string scratch[2];
  Rig* const rigs[] = {&one, &two};
  for (int i = 0; i < 2; ++i) {
    std::string& target = scratch[i];
    rigs[i]->script->on_execute = [&target](const InvocationSpec&, const ProcessSpec& process,
                                            ExecutionReport&) {
      for (const EnvironmentVariable& variable : process.environment) {
        if (variable.name == "TEMP") target = variable.value;
      }
    };
    CRF_REQUIRE(rigs[i]->start());
    CRF_REQUIRE(rigs[i]->run(rigs[i]->create(), 0) == StatusCode::ok);
  }
  CRF_REQUIRE(!scratch[0].empty() && scratch[0].find(' ') == std::string::npos);
  CRF_EXPECT_NE(scratch[0], scratch[1]);
  CRF_REQUIRE_OK(one.runtime->shutdown());
  CRF_EXPECT(!std::filesystem::exists(scratch[0]));
  CRF_EXPECT(std::filesystem::exists(scratch[1]));
}

CRF_TEST(contract_smoke_test_policy_and_retry_count_are_applied) {
  Rig rig("fields");
  CRF_REQUIRE(rig.start());
  const CompilerSessionId id = rig.create();
  // A retry that is refused does not use up the budget of the session.
  CRF_EXPECT(!rig.runtime->retry_phase(id, rig.phase_id(id, 1)).value().committed());
  CRF_REQUIRE_OK(rig.runtime->fail_phase(id, rig.phase_id(id, 1), rig.phase(id, 1).generation,
                                         FailureClass::process_crash, StatusCode::process_crashed,
                                         "crash"));
  CRF_EXPECT(!rig.runtime->retry_phase(id, rig.phase_id(id, 1)).value().committed());
  CRF_EXPECT_EQ(rig.session(id).session_retries_used, static_cast<std::uint32_t>(0));
}

// ---------------------------------------------------------------------------
// Models and processes.
// ---------------------------------------------------------------------------

CRF_TEST(contract_environment_identity_tells_the_path_lists_apart) {
  EnvironmentSpec include;
  include.include_paths = {"C:\\tools"};
  EnvironmentSpec library;
  library.library_paths = {"C:\\tools"};
  EnvironmentRegistry registry;
  const Result<Ref<EnvironmentId>> first = registry.intern(include);
  const Result<Ref<EnvironmentId>> second = registry.intern(library);
  CRF_REQUIRE_OK(first);
  CRF_REQUIRE_OK(second);
  CRF_EXPECT(first.value().id != second.value().id);
}

CRF_TEST(contract_inheritance_allowlist_is_applied) {
  ::SetEnvironmentVariableA("CRF_CONTRACT_LISTED", "listed");
  ::SetEnvironmentVariableA("CRF_CONTRACT_OTHER", "other");
  EnvironmentSpec spec;
  spec.inherited_variables = {"CRF_CONTRACT_LISTED"};
  const Result<std::vector<EnvironmentVariable>> block = build_process_environment(spec);
  CRF_REQUIRE_OK(block);
  bool listed = false;
  for (const EnvironmentVariable& variable : block.value()) {
    if (variable.name == "CRF_CONTRACT_LISTED") listed = variable.value == "listed";
    CRF_EXPECT(variable.name != "CRF_CONTRACT_OTHER");
  }
  CRF_EXPECT(listed);
}

CRF_TEST(contract_changed_toolchain_environment_advances_the_generation) {
  ToolchainIdentity recorded;
  recorded.family = ToolchainFamily::clang_cl;
  recorded.evidence_class = EvidenceClass::synthetic;
  recorded.environment_contract = {EnvironmentVariable{"INCLUDE", "C:\\one"}};
  ToolchainRegistry registry;
  const Result<Ref<ToolchainId>> id = registry.register_toolchain(recorded);
  CRF_REQUIRE_OK(id);
  ToolchainIdentity observed = *registry.find(id.value().id);
  observed.environment_contract.front().value = "C:\\two";
  const Result<ToolchainMutation> mutation = registry.refresh(observed);
  CRF_REQUIRE_OK(mutation);
  CRF_EXPECT(mutation.value().mutated);
  CRF_EXPECT(!registry.is_current(id.value()));
}

CRF_TEST(contract_shared_ancestor_is_no_lineage_cycle) {
  ArtifactRegistry artifacts;
  const auto add = [&artifacts](std::vector<Ref<IntermediateArtifactId>> inputs) {
    IntermediateArtifact artifact;
    artifact.lineage_inputs = std::move(inputs);
    return artifacts.register_artifact(artifact).value();
  };
  const Ref<IntermediateArtifactId> source = add({});
  const Ref<IntermediateArtifactId> left = add({source});
  const Ref<IntermediateArtifactId> right = add({source});
  const Ref<IntermediateArtifactId> image = add({left, right});
  const ProvenanceLog log;
  const Result<std::vector<Ref<IntermediateArtifactId>>> lineage =
      log.trace_lineage(artifacts, image.id);
  CRF_REQUIRE_OK(lineage);
  CRF_EXPECT_EQ(lineage.value().size(), static_cast<std::size_t>(4));
  artifacts.find_mutable(source.id)->lineage_inputs = {image};
  CRF_EXPECT(!log.trace_lineage(artifacts, image.id));
}

CRF_TEST(contract_link_without_a_target_is_a_reparse_point) {
  // Not every build directory is on a volume that supports junctions.
  const std::filesystem::path root =
      normalize_path(std::filesystem::temp_directory_path() /
                     ("crf-contract-junction-" + std::to_string(::GetCurrentProcessId())));
  crftest::ScopedTree tree(root);
  WorkspaceManager manager(WorkspaceOptions{root / "work"});
  const Result<Workspace> workspace =
      manager.create(CompilerSessionId::from_value(1), CompilerSessionGeneration::initial(),
                     CompilerPhaseId::from_value(1), CompilerPhaseGeneration::initial());
  CRF_REQUIRE_OK(workspace);
  const std::filesystem::path target = root / "target";
  std::filesystem::create_directories(target);
  ProcessSpec link;
  link.executable = std::string(kSystemDirectory) + "cmd.exe";
  link.arguments = {"/c", "mklink", "/J",
                    (workspace.value().outputs_directory() / "link").string(), target.string()};
  ProcessSupervisor supervisor;
  const Result<ProcessOutcome> linked = supervisor.run(link, Ref<InvocationId>{});
  CRF_REQUIRE_OK(linked);
  CRF_REQUIRE(linked.value().exited_zero());
  CRF_EXPECT_CODE(workspace.value().resolve("outputs/link/a.obj"), StatusCode::reparse_point_rejected);
  std::filesystem::remove(target);
  CRF_EXPECT_CODE(workspace.value().resolve("outputs/link/a.obj"), StatusCode::reparse_point_rejected);
  std::filesystem::remove(workspace.value().outputs_directory() / "link");
}

CRF_TEST(contract_process_timeout_is_enforced) {
  ProcessSupervisor supervisor;
  ProcessSpec spec = ping(600);
  spec.timeout_millis = 200;
  const Result<ProcessOutcome> outcome = supervisor.run(spec, Ref<InvocationId>{});
  CRF_REQUIRE_OK(outcome);
  CRF_EXPECT(outcome.value().termination == ProcessTermination::timed_out);
  CRF_EXPECT(!outcome.value().exited_zero());
}

// ---------------------------------------------------------------------------
// Control plane.
// ---------------------------------------------------------------------------

namespace {

/// A coordinator with the scripted adapter, served by a thread of its own.
struct Plane {
  explicit Plane(const char* name) : rig(name) {}

  CRF_NODISCARD bool start(bool scripted_executor = true) {
    CoordinatorOptions options;
    options.runtime = rig.options;
    options.server.connection.io_timeout_millis = 100;
    if (!service.start(options)) return false;
    service.runtime().adapters().add(std::make_shared<const ScriptedAdapter>(rig.script));
    if (scripted_executor) {
      service.runtime().set_executor(std::make_shared<ScriptedExecutor>(rig.script));
    }
    server = std::thread([this]() {
      while (running.load()) (void)service.serve_once(20);
    });
    return true;
  }
  ~Plane() {
    running.store(false);
    if (server.joinable()) server.join();
  }

  CRF_NODISCARD std::unique_ptr<FramedConnection> connect() const {
    ConnectionOptions options;
    options.io_timeout_millis = 100;
    Result<std::unique_ptr<FramedConnection>> connection =
        FramedConnection::connect("127.0.0.1", service.port(), options);
    return connection ? std::move(connection.value()) : nullptr;
  }

  Rig rig;
  CoordinatorService service;
  std::atomic<bool> running{true};
  std::thread server;
};

CRF_NODISCARD Message message(MessageType type, std::string payload = {}) {
  Message out;
  out.type = type;
  out.payload = std::move(payload);
  return out;
}

}  // namespace

CRF_TEST(contract_silent_connection_stays_open) {
  Plane plane("silent");
  CRF_REQUIRE(plane.start());
  const std::unique_ptr<FramedConnection> client = plane.connect();
  CRF_REQUIRE(client != nullptr);
  CRF_REQUIRE_OK(client->transact(message(MessageType::ping)));
  std::this_thread::sleep_for(std::chrono::milliseconds(500));
  const Result<Message> pong = client->transact(message(MessageType::ping));
  CRF_REQUIRE_OK(pong);
  CRF_EXPECT(pong.value().type == MessageType::pong);
}

CRF_TEST(contract_answer_may_take_longer_than_the_io_timeout) {
  Plane plane("slow");
  plane.rig.script->on_execute = [](const InvocationSpec&, const ProcessSpec&, ExecutionReport&) {
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
  };
  CRF_REQUIRE(plane.start());
  const std::unique_ptr<FramedConnection> client = plane.connect();
  CRF_REQUIRE(client != nullptr);
  const Result<Message> created = client->transact(
      message(MessageType::create_session, encode_compile_request(plane.rig.request())));
  CRF_REQUIRE_OK(created);
  const Result<CompilerSession> session = decode_session_summary(created.value().payload);
  CRF_REQUIRE_OK(session);
  FieldWriter writer;
  writer.u64(1, session.value().id.value());
  const Result<Message> ran = client->transact(message(MessageType::run_session, writer.take()));
  CRF_REQUIRE_OK(ran);
  const Result<CompilerSession> finished = decode_session_summary(ran.value().payload);
  CRF_REQUIRE_OK(finished);
  CRF_EXPECT(finished.value().state == SessionState::committed);
}

CRF_TEST(contract_request_that_throws_is_refused) {
  Plane plane("throws");
  plane.rig.script->on_plan = []() { throw std::runtime_error("scripted failure"); };
  CRF_REQUIRE(plane.start());
  const std::unique_ptr<FramedConnection> client = plane.connect();
  CRF_REQUIRE(client != nullptr);
  const Result<Message> refused = client->transact(
      message(MessageType::create_session, encode_compile_request(plane.rig.request())));
  CRF_REQUIRE_OK(refused);
  CRF_EXPECT(refused.value().type == MessageType::error);
  CRF_EXPECT_OK(client->transact(message(MessageType::ping)));
}

CRF_TEST(contract_closed_connections_are_released) {
  Plane plane("released");
  CRF_REQUIRE(plane.start());
  for (int i = 0; i < 5; ++i) {
    const std::unique_ptr<FramedConnection> client = plane.connect();
    CRF_REQUIRE(client != nullptr);
    CRF_EXPECT_OK(client->transact(message(MessageType::ping)));
  }
  CRF_EXPECT(wait_until([&plane]() { return plane.service.connection_count() == 0; }));
}

CRF_TEST(contract_occupied_port_leaves_the_durable_state_alone) {
  Rig rig("port");
  CRF_REQUIRE(rig.start());
  const std::uint64_t epoch = rig.runtime->epoch();
  rig.runtime.reset();
  const Result<std::unique_ptr<ControlServer>> occupant = ControlServer::listen(ServerOptions{});
  CRF_REQUIRE_OK(occupant);
  {
    CoordinatorOptions options;
    options.runtime = rig.options;
    options.server.port = occupant.value()->port();
    CoordinatorService service;
    CRF_EXPECT(!service.start(options));
  }
  CRF_REQUIRE(rig.start());
  CRF_EXPECT_EQ(rig.runtime->epoch(), epoch + 1);
}

CRF_TEST(contract_cancellation_reaches_the_compiler_on_a_worker) {
  auto plane = std::make_unique<Plane>("worker");
  plane->rig.script->tool = "PING.EXE";
  plane->rig.script->arguments = {"-n", "600", "127.0.0.1"};
  CRF_REQUIRE(plane->start(false));
  Runtime& runtime = plane->service.runtime();
  WorkerService worker;
  WorkerOptions options;
  options.coordinator_port = plane->service.port();
  options.workspace_root = plane->rig.options.workspace_root;
  CRF_REQUIRE_OK(worker.connect(options));
  std::thread serving([&worker]() { (void)worker.serve(); });
  CRF_EXPECT(wait_until([&plane]() { return plane->service.worker_connected(); }));

  CRF_EXPECT_OK(runtime.discover_toolchain(ToolchainFamily::clang_cl));
  const Result<Ref<CompilerSessionId>> created = runtime.create_session(plane->rig.request());
  const CompilerSessionId id = created ? created.value().id : CompilerSessionId{};
  const std::optional<CompilerSession> session = runtime.find_session(id);
  CRF_EXPECT(session.has_value());
  if (session.has_value()) {
    const CompilerPhaseId phase = session->plan.topological_order().front();
    std::thread driver([&runtime, id, phase]() { (void)runtime.run_phase(id, phase); });
    CRF_EXPECT(wait_until([&worker]() { return worker.processes().live_count() == 1; }));
    CRF_EXPECT_OK(runtime.cancel_phase(id, phase, "no longer needed"));
    // Returns only once the compiler has ended, which takes ten minutes by itself.
    driver.join();
    CRF_EXPECT(runtime.find_session(id)->find_phase(phase)->state == PhaseState::cancelled);
  }
  // The worker leaves when its coordinator does.
  plane.reset();
  serving.join();
}

CRF_TEST(contract_worker_checks_the_workspace_of_the_order_itself) {
  Rig rig("order");
  const Result<std::unique_ptr<ControlServer>> listener = ControlServer::listen(ServerOptions{});
  CRF_REQUIRE_OK(listener);
  WorkerService worker;
  std::thread serving([&]() {
    WorkerOptions options;
    options.coordinator_port = listener.value()->port();
    options.workspace_root = rig.root / "permitted";
    if (worker.connect(options)) (void)worker.serve();
  });
  Result<std::unique_ptr<FramedConnection>> accepted = listener.value()->accept(60000);
  if (accepted) {
    const Result<Message> hello = accepted.value()->receive();
    CRF_EXPECT_OK(hello);
    Message acknowledgement =
        message(MessageType::hello_ack, encode_hello("test", "coordinator", 1, ""));
    acknowledgement.request_id = hello ? hello.value().request_id : 0;
    CRF_EXPECT_OK(accepted.value()->send(acknowledgement));

    // Nothing was prepared, and the directory is not below the permitted root.
    const std::filesystem::path outside = rig.root / "outside";
    std::filesystem::create_directories(outside);
    InvocationSpec order;
    order.id = InvocationId::from_value(1);
    order.generation = InvocationGeneration::initial();
    order.session.id = CompilerSessionId::from_value(1);
    order.phase.id = CompilerPhaseId::from_value(1);
    order.executable = std::string(kSystemDirectory) + "cmd.exe";
    order.executable_identity = probe_file_identity(order.executable, true).value();
    order.arguments = {"/c", "echo", "ran"};
    order.working_directory = outside;
    ProcessSpec process;
    process.working_directory = outside;
    Message start = message(MessageType::start_phase,
                            encode_invocation_order(order, process, outside.string(), "test"));
    start.request_id = 7;
    const Result<Message> reply = accepted.value()->transact(start);
    CRF_EXPECT_OK(reply);
    CRF_EXPECT(reply && reply.value().type == MessageType::error);
    CRF_EXPECT_EQ(worker.executed_phases(), static_cast<std::uint64_t>(0));
    accepted.value()->close();
  }
  CRF_EXPECT_OK(accepted);
  serving.join();
}

CRF_TEST(contract_enum_values_of_a_peer_are_checked) {
  ExecutionReport report;
  CRF_EXPECT_OK(decode_execution_report(encode_execution_report(report)));
  Diagnostic diagnostic;
  diagnostic.severity = static_cast<DiagnosticSeverity>(9);
  report.diagnostics.push_back(diagnostic);
  CRF_EXPECT(!decode_execution_report(encode_execution_report(report)));
  CompileRequest request;
  request.policy.reproducibility = static_cast<ReproducibilityPolicy>(7);
  CRF_EXPECT(!decode_compile_request(encode_compile_request(request)));
}

CRF_TEST(contract_report_of_a_verbose_compiler_arrives) {
  ExecutionReport report;
  report.executed = true;
  report.process.capture.standard_output = std::string(3u << 20, 'o');
  report.process.capture.standard_output_bytes = report.process.capture.standard_output.size();
  const Result<ExecutionReport> decoded = decode_execution_report(encode_execution_report(report));
  CRF_REQUIRE_OK(decoded);
  const ProcessCapture& capture = decoded.value().process.capture;
  CRF_EXPECT(decoded.value().executed);
  CRF_EXPECT(capture.truncated);
  CRF_EXPECT_EQ(capture.standard_output.size() + capture.dropped_standard_output_bytes,
                static_cast<std::uint64_t>(3u << 20));
}

#if defined(CRF_TOOL_DIR)
namespace {

CRF_NODISCARD ProcessOutcome run_cli(std::vector<std::string> arguments) {
  ProcessSpec spec;
  spec.executable = normalize_path(std::filesystem::path(CRF_TOOL_DIR) / "crf_cli.exe");
  spec.arguments = std::move(arguments);
  ProcessSupervisor supervisor;
  const Result<ProcessOutcome> outcome = supervisor.run(spec, Ref<InvocationId>{});
  return outcome ? outcome.value() : ProcessOutcome{};
}

}  // namespace

CRF_TEST(contract_cli_lists_the_sessions_of_a_coordinator) {
  Plane plane("cli");
  CRF_REQUIRE(plane.start());
  const std::unique_ptr<FramedConnection> client = plane.connect();
  CRF_REQUIRE(client != nullptr);
  const Result<Message> created = client->transact(
      message(MessageType::create_session, encode_compile_request(plane.rig.request())));
  CRF_REQUIRE_OK(created);
  const Result<CompilerSession> session = decode_session_summary(created.value().payload);
  CRF_REQUIRE_OK(session);
  const ProcessOutcome listed =
      run_cli({"--coordinator", plane.service.endpoint(), "session", "list"});
  CRF_EXPECT(listed.exited_zero());
  CRF_EXPECT(listed.capture.standard_output.find(session.value().id.to_string()) !=
             std::string::npos);
}

CRF_TEST(contract_cli_refuses_options_without_a_value) {
  CRF_EXPECT_EQ(run_cli({"--help"}).exit_code, 0u);
  CRF_EXPECT_EQ(run_cli({"--coordinator"}).exit_code, 2u);
  const ProcessOutcome refused =
      run_cli({"--coordinator", "127.0.0.1:70000", "session", "list"});
  CRF_EXPECT_EQ(refused.exit_code, 1u);
  CRF_EXPECT(refused.capture.standard_error.find("HOST:PORT") != std::string::npos);
}
#endif
