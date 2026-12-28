#include "Administration.h"
#include "SystemLogin.h"
#include <fic/ipc/FicIpcClient.h>
#include <set>

namespace fic::identity::pam::mfa_v2::admin {
namespace {
using namespace fic::ipc;
using R = EnrollmentResult;
using S = StoreStatus;
using namespace std::chrono_literals;

void schema(const Json& request, std::initializer_list<const char*> keys) {
    for (const auto& item : request.items()) {
        const auto& k = item.key();
        require(k == "api_version" || k == "command" || k == "operation" ||
                std::find(keys.begin(),keys.end(),k) != keys.end());
    }
}

Json success(Json payload = Json::object()) {
    auto response = make_ok_response();
    response.update(payload);
    return response;
}

std::string hex(std::string_view bytes) {
    constexpr char digits[] = "0123456789abcdef";
    std::string result;
    for (unsigned char c : bytes) {
        result += digits[c >> 4];
        result += digits[c & 15];
    }
    return result;
}

void checked(R result, MfaEnrollmentFlow& flow, R expected = R::Ok) {
    if (result == expected) return;
    if (flow.storage() == S::DurabilityUnknown) throw Failure{"DurabilityUnknown"};
    switch (result) {
    case R::Busy: throw Failure{"Busy"};
    case R::Existing: throw Failure{"Existing"};
    case R::Registered: throw Failure{"Registered"};
    case R::Unauthorized: throw Failure{"Authority"};
    case R::Stale: throw Failure{"Stale"};
    case R::Missing: throw Failure{"Missing"};
    case R::Storage: throw Failure{"Storage"};
    case R::Timeout: throw Failure{"Expired"};
    default: throw Failure{"EnrollmentFailed"};
    }
}

Json metadata(const InventoryEntry& e) {
    Json row{{"uid",e.uid}};
    if (!e.proven) {
        row["state"] = e.status == S::Unsafe ? "Unsafe" : e.missingObject ? "ReceiptOnly" :
            e.missingReceipt ? "NoReceipt" : e.status == S::Corrupt ? "Corrupt" :
            e.status == S::Unowned ? "Mismatch" : "Unproven";
        return row;
    }
    const auto& record = e.proven->record;
    row["user"] = record.subject.name;
    row["revision"] = record.revision;
    row["instance"] = hex(record.incarnation);
    row["binding"] = e.status == S::WrongSubject ? "Orphan" : e.status == S::Incompatible ?
        "Incompatible" : e.status == S::Ready ? "Local" : "Unknown";
    row["state"] = "Empty";
    if (auto c = std::get_if<Confirmed>(&record.data.state)) {
        row["state"] = "Confirmed";
        row["generation"] = c->generation;
        if (auto f = std::get_if<FidoRegistration>(&c->factor)) {
            row["keys"] = Json::array();
            for (const auto& key : f->keys) row["keys"].push_back(digest(key.id));
        }
    } else if (auto g = std::get_if<Grant>(&record.data.state)) {
        row.update({{"state","Grant"},{"grant",g->id},{"expires",g->expires},{"remaining",g->remaining}});
    }
    return row;
}

void expected(const Json& j, const Snapshot& snapshot) {
    require(number(j,"revision") == snapshot.record.revision &&
            j.at("instance") == hex(snapshot.record.incarnation), "Stale");
}
}

void Administration::audit(const Peer& peer, const Json& fields, Json& response) {
    std::string error;
    try {
        // Only server-built fields and fixed result codes enter AdminAudit.
        auto event = make_admin_ipc_audit_event(peer, {{"command","mfa_v2"}}, response);
        event["mfa"] = fields;
        if (auditWriter ? auditWriter(event)
                        : core::security_audit::appendJsonLine(auth.root/"audit",event,error)) return;
    } catch (...) {}
    response["audit_failed"] = true;
}

std::string Administration::dispatch(int client, const std::string& packet, const PolicyOperation& policy) {
    Peer peer;
    Json request, fields = Json::object(), response;
    std::string error;
    ucred credentials{};
    socklen_t len = sizeof(credentials);
    if (!getsockopt(client,SOL_SOCKET,SO_PEERCRED,&credentials,&len) && len == sizeof(credentials))
        peer = {true,credentials.uid,credentials.gid,credentials.pid,{}};
    try {
        require(peer.available && peer.uid >= 0, "Unauthorized");
        require(parse_request_json(packet,request,error) && request.at("command") == "mfa_v2");
        // The shared JSON parser keeps the last duplicate. Reject ambiguous input.
        std::map<int,std::set<std::string>> keys;
        auto unique = Json::parse(packet,[&](int depth, Json::parse_event_t event, Json& value) {
            if (event == Json::parse_event_t::key)
                require(keys[depth].insert(value.get<std::string>()).second);
            return true;
        });
        response = execute(peer,unique,fields,policy);
    } catch (Failure e) {
        response = make_error_response(e.reason);
        if (e.uid) response["blocking_uid"] = *e.uid;
        if (e.retired) response["retired"] = e.retired;
    } catch (const Json::exception&) { response = make_error_response("InvalidRequest"); }
      catch (...) { response = make_error_response("Unavailable"); }
    audit(peer,fields,response);
    response["api_version"] = API_VERSION;
    return response.dump();
}

void Administration::invalidate() {
    std::unique_lock lock(auth.barrier);
    for (auto& pair : tickets) pair.second->live = false;
}

void Administration::reap() {
    for (auto it = tickets.begin(); it != tickets.end();) {
        auto& t = *it->second;
        if (t.job.valid() && t.job.wait_for(0ms) == std::future_status::ready) {
            try { t.result = t.job.get(); } catch (...) { t.result = R::Storage; }
            auto event = t.audit;
            event["phase"] = t.confirming ? "confirm" : "begin";
            auto result = *t.result == (t.confirming ? R::Verified : R::Started)
                ? make_ok_response() : make_error_response("EnrollmentFailed");
            audit(t.actor,event,result);
        }
        if (!t.job.valid() && (!t.live || Clock::now() >= t.deadline)) it = tickets.erase(it);
        else ++it;
    }
}

Json Administration::resume(const Peer& actor, const Json& j, Json& fields) {
    const auto op = j.at("operation");
    if (op == "confirm") schema(j,{"ticket","answer"});
    else schema(j,{"ticket"});
    auto it = tickets.find(j.at("ticket").get<std::string>());
    require(it != tickets.end() && it->second->actor.uid == actor.uid, "InvalidTicket");
    auto& t = *it->second;
    fields.update(t.audit);
    fields["begin"] = t.audit.at("operation");
    fields["operation"] = op;
    require(t.live && Clock::now() < t.deadline, "Expired");
    if (op == "cancel") {
        std::unique_lock guard(auth.barrier);
        require(!t.confirming, "Finalizing");
        t.live = false;
        return success();
    }
    if (op == "poll") {
        require(t.fido);
        if (t.job.valid()) return success({{"state","Working"}});
        require(t.result.has_value(), "NotPending");
        auto result = *t.result;
        t.result.reset();
        if (t.confirming || result != R::Started) t.live = false;
        checked(result,*t.flow,t.confirming ? R::Verified : R::Started);
        return success({{"state", t.confirming ? "Confirmed" : "Pending"}});
    }
    require(!t.confirming && !t.job.valid() && !t.result, "NotPending");
    if (t.fido) {
        require(!j.contains("answer"));
        t.confirming = true;
        t.job = std::async(std::launch::async,[&t]{ return t.flow->confirm(); });
        return success({{"state","Working"}});
    }
    const auto answer = j.at("answer").get<std::string>();
    require((answer.size() == 6 || answer.size() == 8) &&
            answer.find_first_not_of("0123456789") == answer.npos);
    auto owned = std::move(it->second); // consume before invoking the provider
    tickets.erase(it);
    checked(t.flow->confirm(answer),*t.flow,R::Verified);
    return success({{"state","Confirmed"}});
}

Json Administration::execute(const Peer& actor, const Json& j, Json& fields, const PolicyOperation& policy) {
    const auto op = j.at("operation").get<std::string>();
    static const std::set<std::string> allowed{"status","profile","enable","disable","list",
        "create","replace","add-key","revoke","confirm","cancel","poll","retire-orphan",
        "token-issue","token-status","token-revoke","resolve","remove-key"
#ifdef FIC_MFA_V2_UNLOCK
        ,"unlock-grace-period"
#endif
    };
    require(allowed.count(op));
    fields["operation"] = op;
    if (op == "confirm" || op == "cancel" || op == "poll") return resume(actor,j,fields);
    if (op == "enable" || op == "disable") {
        schema(j,{});
        if (policy) {
            auto result = policy(op,j);
            if (op == "disable" && (result.value("ok",false) || result.value("saved",false)))
                invalidate();
            return result;
        }
        auth.transition(op == "enable");
        if (op == "disable") invalidate();
        return success();
    }
#ifdef FIC_MFA_V2_UNLOCK
    if (op == "unlock-grace-period") {
        schema(j,{"minutes"});
        const auto& value = j.at("minutes");
        require(value.is_number_integer() && (!value.is_number_unsigned() || value.get<Id>() <= 60));
        const auto minutes = value.get<std::int64_t>();
        require(minutes >= -1 && minutes <= 60);
        fields["minutes"] = minutes;
        if (policy) return policy(op,j);
        auth.setUnlockGrace(minutes);
        return success();
    }
#endif
    if (op == "profile") {
        schema(j,{"profile","preview","confirmation"});
        const auto profile = parseProfile(j.at("profile"));
        const bool preview = j.value("preview",false);
        const auto confirmation = j.value("confirmation",std::string{});
        require(!preview || confirmation.empty());
        auto result = auth.change(profile,preview,confirmation);
        if (result.value("changed",false)) invalidate();
        fields["provider"] = encode(profile).at("provider");
        return success(std::move(result));
    }
    const auto state = auth.read();
    fields["provider"] = encode(state.profile).at("provider");
    if (op == "status") {
        schema(j,{});
        auto status = state.describe();
#ifdef FIC_MFA_V2_UNLOCK
        if (state.facts.lifecycle == Lifecycle::Applied &&
            SystemLogin::restrictsKdeFingerprint(auth.root,state.generation))
            status["kde_fingerprint_restricted"] = true;
#endif
        return success(std::move(status));
    }
    MfaSubjectStore store(auth.paths,state.profile);
    if (op == "list") {
        schema(j,{});
        const auto rows = store.inventory();
        require(bool(rows),"Store");
        Json entries = Json::array();
        for (const auto& row : *rows) entries.push_back(metadata(row));
        return success({{"entries",entries}});
    }
    require(state.available(), "Authority");
    if (op == "resolve") {
        schema(j,{"user"});
        const auto target = store.resolve(j.at("user").get<std::string>());
        require(bool(target),"TargetOrOwnership");
        return success({{"uid",target->uid},{"user",target->name}});
    }
    const Subject user{static_cast<std::uint32_t>(number(j,"uid",UINT32_MAX-1)),
                       j.at("user").get<std::string>()};
    require(!user.name.empty() && user.name.size() <= 128 &&
            user.name.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-$") ==
                std::string::npos && user.name != "." && user.name != "..");
    if (op == "retire-orphan") {
        schema(j,{"uid","user","revision","instance"});
        std::unique_lock guard(auth.barrier);
        auto lease = auth.lease(true);
        require(bool(lease) && mayChangeProfile(auth.read().facts), "NotReleased");
        const auto rows = store.inventory();
        require(bool(rows),"Store");
        for (const auto& row : *rows) {
            if (row.uid != user.uid || row.status != S::WrongSubject || !row.proven ||
                row.proven->record.subject.name != user.name) continue;
            fields["user"] = user.name;
            expected(j,*row.proven);
            auto result = store.retireOrphan(*row.proven);
            require(result == S::Removed, result == S::DurabilityUnknown ? "DurabilityUnknown" : "RetirementFailed");
            return success();
        }
        throw Failure{"OrphanNotProven"};
    }
    const auto prior = store.read(user);
    require(prior.status == S::Missing || prior.status == S::Ready || prior.status == S::Incompatible,
            "TargetOrOwnership");
    fields["user"] = user.name;
    fields["uid"] = user.uid;
    if (op.rfind("token-",0) == 0) {
        MfaEnrollmentFlow flow(store,auth.source(state,user,[]{ return true; }),state.rp);
        if (op == "token-revoke") {
            schema(j,{"uid","user","grant"});
            const auto id = number(j,"grant");
            checked(flow.revoke(id),flow);
            fields["grant"] = id;
            return success();
        }
        EnrollmentToken token;
        GrantInfo info;
        R result = R::Ok;
        if (op == "token-issue") {
            schema(j,{"uid","user","ttl","uses"});
            checked(flow.issue(token,j.contains("ttl") ? number(j,"ttl",86400) : 3600,
                               j.contains("uses") ? number(j,"uses",5) : 3, &info),flow);
        } else {
            schema(j,{"uid","user"});
            result = flow.status(info);
        }
        if (result == R::Missing || result == R::Expired)
            return success({{"current",false},{"state",result == R::Missing ? "Missing" : "Expired"}});
        if (result != R::Stale && result != R::Exhausted) checked(result,flow);
        fields["grant"] = info.id;
        auto out = success({{"grant",info.id},{"issued",info.issued},{"expires",info.expires},
                            {"remaining",info.remaining},{"current",info.current && info.remaining > 0},
                            {"state",!info.current ? "Stale" : info.remaining ? "Active" : "Exhausted"}});
        if (op == "token-issue") out["token"] = std::string(token.value());
        return out;
    }
    auto confirmed = prior.snapshot ? std::get_if<Confirmed>(&prior.snapshot->record.data.state) : nullptr;
    if (op == "remove-key") {
        schema(j,{"uid","user","revision","instance","key"});
        require(confirmed && prior.status == S::Ready,"Missing");
        expected(j,*prior.snapshot);
        const auto* reg = std::get_if<FidoRegistration>(&confirmed->factor);
        require(reg && reg->keys.size() == 2,"InvalidKey");
        std::string id;
        for (const auto& k : reg->keys)
            if (digest(k.id) == j.at("key")) id = k.id;
        require(!id.empty(),"InvalidKey");
        std::unique_lock guard(auth.barrier);
        auto writer = auth.lease(true);
        require(bool(writer),"Busy");
        const auto now = auth.read();
        require(now.available() && now.fingerprint == state.fingerprint,"Authority");
        std::atomic_uint64_t epoch{now.generation};
        MfaFido provider(store,user,state.rp,epoch);
        const auto result = provider.remove(*prior.snapshot,id);
        require(result == S::Updated, result == S::DurabilityUnknown ? "DurabilityUnknown" :
                result == S::Conflict ? "Stale" : "Storage");
        return success();
    }
    if (op == "revoke") {
        schema(j,{"uid","user","revision","instance"});
        require(confirmed,"Missing");
        expected(j,*prior.snapshot);
        std::unique_lock guard(auth.barrier);
        auto writer = auth.lease(true);
        require(bool(writer),"Busy");
        const auto now = auth.read();
        require(now.available() && now.fingerprint == state.fingerprint,"Authority");
        auto result = S::LastRegistration;
        if (mayChangeProfile(now.facts)) result = store.revokeReleased(*prior.snapshot,now.facts);
        else {
            auto rows = store.inventory();
            require(bool(rows),"Store");
            for (const auto& row : *rows) {
                if (row.uid == user.uid || !now.confirmed(row)) continue;
                result = store.revoke(*prior.snapshot,row.proven->record.subject);
                break;
            }
        }
        require(result != S::LastRegistration,"LastRegistration");
        require(result == S::Updated,result == S::DurabilityUnknown ? "DurabilityUnknown" : "Storage");
        return success();
    }

    const bool fido = std::holds_alternative<FidoProfile>(state.profile.parameters());
    std::string replace;
    if (op == "create") {
        schema(j,{"uid","user"});
        require(!prior.snapshot || std::holds_alternative<Empty>(prior.snapshot->record.data.state),"Existing");
    } else {
        require(confirmed && prior.status == S::Ready,"Missing");
        expected(j,*prior.snapshot);
        if (fido && op == "replace") {
            schema(j,{"uid","user","revision","instance","key"});
            for (const auto& key : std::get<FidoRegistration>(confirmed->factor).keys)
                if (j.at("key") == digest(key.id)) replace = key.id;
            require(!replace.empty(),"InvalidKey");
        } else {
            schema(j,{"uid","user","revision","instance"});
            require(fido == (op == "add-key"));
        }
    }
    require(tickets.size() < 16,"Busy");
    auto id = randomId();
    auto entry = std::make_unique<Ticket>();
    auto& t = *entry;
    t.actor = actor;
    t.audit = fields;
    t.fido = fido;
    t.deadline = Clock::now() + budget;
    auto bound = auth.source(state,user,[&t] { return t.live && Clock::now() < t.deadline; });
    bound.expected = [witness = prior.snapshot ? prior.snapshot->objectWitness : std::string{}](const Snapshot* s) {
        return s ? s->objectWitness == witness : witness.empty();
    };
    t.flow = std::make_unique<MfaEnrollmentFlow>(store,bound,state.rp);
    auto out = success({{"ticket",id},{"state",fido ? "Working" : "Pending"}});
    if (fido) {
        t.job = std::async(std::launch::async,[&t,limit=budget,replace] {
            return t.flow->administrative(limit,MfaFido::onlyDevice,replace);
        });
    } else {
        checked(t.flow->administrative(budget),*t.flow,R::Started);
        auto material = t.flow->secret();
        require(!material.empty(),"Authority");
        out.update({{"seed_hex",hex(material)},{"issuer","FIC-"+state.rp},
                    {"uid",user.uid},{"user",user.name},{"profile",encode(state.profile)}});
        if (std::holds_alternative<HotpProfile>(state.profile.parameters())) out["counter"] = 0;
    }
    require(tickets.emplace(id,std::move(entry)).second,"Random");
    return out;
}
}
