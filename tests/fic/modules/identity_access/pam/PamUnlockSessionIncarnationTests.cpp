// The production incarnation source is logind's Session.TimestampMonotonic
// property (CLOCK_MONOTONIC microseconds).
//
// This test drives the EXACT production query (readUnlockSessionIncarnation)
// against a private D-Bus with a fake org.freedesktop.login1 service, so the
// Manager.GetSession call, the Session interface, the property name and its
// 't' signature, the value propagation and the error mapping are all exercised:
// a wall-clock accessor or a wrong property cannot pass. No live logind and no
// system bus are required, and nothing on the host is modified.
#include "modules/identity_access/pam/PamUnlockSessionBinding.h"

#include <systemd/sd-bus.h>

#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>

namespace {

using namespace fic::identity::pam;

void require(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}

// Fake logind: one session object and a settable incarnation/behaviour.
struct FakeLogind {
    std::atomic<std::uint64_t> monotonic{0};
    std::atomic<bool> sessionMissing{false};
    std::atomic<bool> getSessionFails{false};
    std::atomic<bool> propertyFails{false};

    std::string sessionPath() {
        std::lock_guard<std::mutex> lock(mutex_);
        return sessionPath_;
    }
    void rememberSessionId(const std::string& id) {
        std::lock_guard<std::mutex> lock(mutex_);
        lastSessionId_ = id;
    }
    std::string lastSessionId() {
        std::lock_guard<std::mutex> lock(mutex_);
        return lastSessionId_;
    }

private:
    std::mutex mutex_;
    std::string sessionPath_ = "/org/freedesktop/login1/session/_35";
    std::string lastSessionId_;
};

int sessionProperty(sd_bus*, const char*, const char*, const char* property,
                    sd_bus_message* reply, void* userdata, sd_bus_error*) {
    auto& fake = *static_cast<FakeLogind*>(userdata);
    if (std::strcmp(property, "TimestampMonotonic") != 0) return -1;
    if (fake.propertyFails.load()) return -1;
    return sd_bus_message_append(reply, "t", fake.monotonic.load());
}

const sd_bus_vtable sessionVtable[] = {
    SD_BUS_VTABLE_START(0),
    SD_BUS_PROPERTY("TimestampMonotonic", "t", sessionProperty, 0,
                    SD_BUS_VTABLE_PROPERTY_CONST),
    SD_BUS_VTABLE_END,
};

int getSession(sd_bus_message* message, void* userdata, sd_bus_error* error) {
    auto& fake = *static_cast<FakeLogind*>(userdata);
    const char* id = nullptr;
    if (sd_bus_message_read(message, "s", &id) < 0 || !id)
        return sd_bus_error_setf(error, SD_BUS_ERROR_INVALID_ARGS,
                                 "missing session id");
    fake.rememberSessionId(id);
    if (fake.getSessionFails.load())
        return sd_bus_error_setf(error, SD_BUS_ERROR_FAILED,
                                 "logind manager failure");
    if (fake.sessionMissing.load())
        return sd_bus_error_setf(error, "org.freedesktop.login1.NoSuchSession",
                                 "no such session");
    return sd_bus_reply_method_return(message, "o",
                                      fake.sessionPath().c_str());
}

const sd_bus_vtable managerVtable[] = {
    SD_BUS_VTABLE_START(0),
    SD_BUS_METHOD("GetSession", "s", "o", getSession, SD_BUS_VTABLE_UNPRIVILEGED),
    SD_BUS_VTABLE_END,
};

} // namespace

namespace {

// Private session bus + fake logind service. Everything runs in this process
// against a throwaway dbus-daemon; the host bus and logind are untouched.
class BusFixture {
public:
    bool start(std::string& error) {
        if (!startDaemon(error)) return false;
        sd_bus* server = nullptr;
        if (::sd_bus_new(&server) < 0) {
            error = "server bus allocation failed";
            return false;
        }
        server_ = server;
        if (::sd_bus_set_address(server_, address_.c_str()) < 0 ||
            ::sd_bus_set_bus_client(server_, 1) < 0 ||
            ::sd_bus_start(server_) < 0) {
            error = "server bus connection failed";
            return false;
        }
        if (::sd_bus_add_object_vtable(server_, nullptr,
                                       "/org/freedesktop/login1",
                                       "org.freedesktop.login1.Manager",
                                       managerVtable, &fake_) < 0 ||
            ::sd_bus_add_object_vtable(server_, nullptr,
                                       "/org/freedesktop/login1/session/_35",
                                       "org.freedesktop.login1.Session",
                                       sessionVtable, &fake_) < 0 ||
            ::sd_bus_request_name(server_, "org.freedesktop.login1", 0) < 0) {
            error = "fake logind registration failed";
            return false;
        }
        worker_ = std::thread([this] {
            while (!stop_.load()) {
                ::sd_bus_process(server_, nullptr);
                ::sd_bus_wait(server_, 20000);
            }
        });
        sd_bus* client = nullptr;
        if (::sd_bus_new(&client) < 0) {
            error = "client bus allocation failed";
            return false;
        }
        client_ = client;
        if (::sd_bus_set_address(client_, address_.c_str()) < 0 ||
            ::sd_bus_set_bus_client(client_, 1) < 0 ||
            ::sd_bus_start(client_) < 0) {
            error = "client bus connection failed";
            return false;
        }
        ::sd_bus_set_method_call_timeout(client_, 5000000);
        error.clear();
        return true;
    }

    ~BusFixture() {
        // The worker may still be inside sd_bus_process()/sd_bus_wait() on
        // server_: stop it and join BEFORE the bus object is closed/freed.
        stop_.store(true);
        if (worker_.joinable()) worker_.join();
        if (client_ != nullptr) ::sd_bus_unref(client_);
        if (server_ != nullptr) ::sd_bus_unref(server_);
        if (daemonPid_ > 0) {
            ::kill(daemonPid_, SIGTERM);
            int status = 0;
            ::waitpid(daemonPid_, &status, 0);
        }
    }

    sd_bus* client() const { return client_; }
    FakeLogind& fake() { return fake_; }

    static bool daemonAvailable() {
        for (const char* candidate : {"/usr/bin/dbus-daemon",
                                      "/bin/dbus-daemon"}) {
            if (::access(candidate, X_OK) == 0) return true;
        }
        return false;
    }

private:
    bool startDaemon(std::string& error) {
        int pipeFds[2];
        if (::pipe(pipeFds) != 0) {
            error = "pipe failed";
            return false;
        }
        daemonPid_ = ::fork();
        if (daemonPid_ < 0) {
            error = "fork failed";
            return false;
        }
        if (daemonPid_ == 0) {
            ::dup2(pipeFds[1], STDOUT_FILENO);
            ::close(pipeFds[0]);
            ::close(pipeFds[1]);
            ::execlp("dbus-daemon", "dbus-daemon", "--session", "--nofork",
                     "--print-address", static_cast<char*>(nullptr));
            ::_exit(127);
        }
        ::close(pipeFds[1]);
        char buffer[512] = {};
        std::size_t length = 0;
        while (length + 1 < sizeof(buffer)) {
            const ssize_t readBytes =
                ::read(pipeFds[0], buffer + length, 1);
            if (readBytes <= 0 || buffer[length] == '\n') break;
            ++length;
        }
        ::close(pipeFds[0]);
        address_.assign(buffer, length);
        if (address_.rfind("unix:path=", 0) != 0) {
            error = "dbus-daemon did not publish a session address";
            return false;
        }
        return true;
    }

    FakeLogind fake_;
    std::string address_;
    pid_t daemonPid_ = -1;
    sd_bus* server_ = nullptr;
    sd_bus* client_ = nullptr;
    std::thread worker_;
    std::atomic<bool> stop_{false};
};

} // namespace


namespace {

// The value must be logind's TimestampMonotonic: the fixture publishes a small
// monotonic-looking value that no CLOCK_REALTIME accessor could return, and the
// production query must return it verbatim for the requested session id.
void testMonotonicValueIsPropagated(BusFixture& fixture) {
    fixture.fake().monotonic.store(9876543210123ULL);
    std::uint64_t value = 0;
    std::string error;
    const auto result =
        readUnlockSessionIncarnation(fixture.client(), "35", value, error);
    require(result == UnlockSessionLookup::Found, "read failed: " + error);
    require(value == 9876543210123ULL,
            "incarnation is not the logind TimestampMonotonic value");
    require(fixture.fake().lastSessionId() == "35",
            "the requested session id was not forwarded to logind");
    // A second session and a new value are read independently.
    fixture.fake().monotonic.store(42ULL);
    value = 0;
    require(readUnlockSessionIncarnation(fixture.client(), "c7", value, error) ==
                UnlockSessionLookup::Found,
            error);
    require(value == 42ULL && fixture.fake().lastSessionId() == "c7",
            "the second incarnation read returned the wrong session/value");
}

void testAbsentAndErrorMapping(BusFixture& fixture) {
    std::uint64_t value = 123;
    std::string error;
    fixture.fake().sessionMissing.store(true);
    require(readUnlockSessionIncarnation(fixture.client(), "35", value, error) ==
                UnlockSessionLookup::Absent,
            "NoSuchSession was not mapped to Absent: " + error);
    require(value == 0, "an absent session produced an incarnation");

    fixture.fake().sessionMissing.store(false);
    fixture.fake().getSessionFails.store(true);
    require(readUnlockSessionIncarnation(fixture.client(), "35", value, error) ==
                UnlockSessionLookup::Error,
            "a logind manager failure was not an error");
    fixture.fake().getSessionFails.store(false);

    // A failed mandatory property read never yields a binding.
    fixture.fake().propertyFails.store(true);
    require(readUnlockSessionIncarnation(fixture.client(), "35", value, error) ==
                UnlockSessionLookup::Error,
            "a failed TimestampMonotonic read produced an incarnation");
    fixture.fake().propertyFails.store(false);

    // A zero timestamp is not an incarnation.
    fixture.fake().monotonic.store(0);
    require(readUnlockSessionIncarnation(fixture.client(), "35", value, error) ==
                UnlockSessionLookup::Error,
            "a zero TimestampMonotonic produced an incarnation");
    fixture.fake().monotonic.store(7);

    // Invalid input never reaches the bus.
    require(readUnlockSessionIncarnation(fixture.client(), "bad/id", value,
                                         error) == UnlockSessionLookup::Error,
            "an invalid session id produced an incarnation");
    require(readUnlockSessionIncarnation(nullptr, "35", value, error) ==
                UnlockSessionLookup::Error,
            "a missing bus produced an incarnation");
}

} // namespace

int main() {
    if (!BusFixture::daemonAvailable()) {
        std::cout << "SKIP dbus-daemon is not available\n";
        return 77;
    }
    BusFixture fixture;
    std::string error;
    if (!fixture.start(error)) {
        std::cerr << "PamUnlockSessionIncarnationTests failed: " << error
                  << '\n';
        return 1;
    }
    try {
        testMonotonicValueIsPropagated(fixture);
        testAbsentAndErrorMapping(fixture);
    } catch (const std::exception& failure) {
        std::cerr << "PamUnlockSessionIncarnationTests failed: "
                  << failure.what() << '\n';
        return 1;
    }
    std::cout << "PamUnlockSessionIncarnationTests passed\n";
    return 0;
}
