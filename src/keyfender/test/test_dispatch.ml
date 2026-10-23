(* Copyright 2023 - 2023, Nitrokey GmbH
   SPDX-License-Identifier: EUPL-1.2
*)

open Cohttp
open Lwt.Infix
open Test_dispatch_helpers
open Test_utils

let () =
  Printexc.record_backtrace true;
  Fmt_tty.setup_std_outputs ();
  Logs.set_reporter (Logs_fmt.reporter ());
  Logs.set_level (Some Debug);
  Keyfender.Crypto.set_test_params ()

let ( @? ) name fn =
  Alcotest.test_case name `Quick (fun () ->
      Alcotest.(check bool) "OK" true (fn ()))

let jsonable to_yojson =
  let pp = Fmt.using to_yojson Yojson.Safe.pretty_print in
  Alcotest.testable pp ( = )

let get_ok_result topic = function
  | Ok x -> x
  | Error (`Msg err) -> Alcotest.failf "%s: %s" topic err

let returns_json of_yojson ~with_status r =
  r
  |> returns_string ~content_type:"application/json" ~with_status
  |> Yojson.Safe.from_string |> of_yojson
  |> function
  | Ok v -> v
  | Error e -> Alcotest.failf "Failed to convert returned JSON: %s" e

let returns_json_equal of_yojson to_yojson ~expected ~with_status r =
  let actual = r |> returns_json of_yojson ~with_status in
  Alcotest.(
    check' (jsonable to_yojson) ~expected ~actual ~msg:"returned json matches")

let returns_stream' ~with_status = function
  | new_state, Some (status, _, body, _) ->
      let err = msg_with_body body "incorrect return code" in
      Alcotest.(check http_status) err with_status status;
      begin match body with
      | `Stream s -> (new_state, s)
      | _ -> Alcotest.fail "did not return string"
      end
  | _ -> Alcotest.fail "invalid response form (route not found?)"

let returns_stream ~with_status r =
  let _, body = returns_stream' ~with_status r in
  body

let empty =
  "a request for / will produce no result" @? fun () ->
  match request "/" with _, None -> true | _ -> false

let health_alive_ok =
  "a request for /health/alive will produce a HTTP 200" @? fun () ->
  match request "/health/alive" with
  | _, Some (`OK, _, _, _) -> true
  | _ -> false

let health_ready_ok =
  "a request for /health/ready in operational state will produce an HTTP 200"
  @? fun () ->
  match request ~hsm_state:(operational_mock ()) "/health/ready" with
  | _, Some (`OK, _, _, _) -> true
  | _ -> false

let health_ready_error_precondition_failed =
  "a request for /health/ready in unprovisioned state will produce an HTTP 412"
  @? fun () ->
  match request "/health/ready" with
  | _, Some (`Precondition_failed, _, _, _) -> true
  | _ -> false

let health_state_ok =
  "a request for /health/state will produce an HTTP 200 and returns the state \
   as json"
  @? fun () ->
  let hsm_state = operational_mock () in
  match request ~hsm_state "/health/state" with
  | _, Some (`OK, _, `String body, _) ->
      String.equal body @@ Yojson.Safe.to_string
      @@ Keyfender.Json.state_to_yojson @@ Hsm.state hsm_state
  | _ -> false

let random_ok =
  "a request for /random will produce an HTTP 200 and returns random data"
  @? fun () ->
  let body = `String {| { "length": 10 } |} in
  let hsm_state = operational_mock () in
  let headers = operator_headers in
  match request ~meth:`POST ~hsm_state ~headers ~body "/random" with
  | _, Some (`OK, _, _, _) -> true
  | _ -> false

let random_error_bad_length =
  "a request for /random will produce an HTTP 400" @? fun () ->
  let body = `String {| { "length": 10000 } |} in
  let hsm_state = operational_mock () in
  let headers = operator_headers in
  match request ~meth:`POST ~hsm_state ~headers ~body "/random" with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let unprovisioned_mock_with_mbox ?(continuation = fun _ -> Lwt_result.return ())
    ?(platform = platform) f =
  Lwt_main.run
    ( Kv_mem.connect () >>= fun kv ->
      Hsm.boot ~platform software_update_key kv >>= fun (state, o, m) ->
      Lwt.async (fun () ->
          let rec go () =
            Lwt_mvar.take o >>= fun cb ->
            Lwt_mvar.put m (Ok (f cb)) >>= fun () -> go ()
          in
          go ());
      continuation state >|= fun _ ->
      enable_access_log_debug ();
      (kv, state) )

let operational_mock_with_mbox'' =
  unprovisioned_mock_with_mbox ~continuation:(fun state ->
      Hsm.provision state ~unlock:"unlockPassphrase" ~admin:"test1Passphrase"
        Ptime.epoch
      >>= fun _ ->
      Hsm.User.add state (user "operator") ~role:`Operator
        ~passphrase:"test2Passphrase" ~name:"operator"
      >>= fun _ ->
      Hsm.User.add_tag state (user "operator") ~tag:"berlin" >>= fun _ ->
      Hsm.User.add state (user "backup") ~role:`Backup
        ~passphrase:"backupUserPassphrase" ~name:"backup")

let operational_mock_with_mbox' ?platform f =
  operational_mock_with_mbox'' ?platform f |> snd

let operational_mock_with_mbox ?platform () =
  operational_mock_with_mbox' ?platform (fun _ -> Hsm.EmptyResult)

let mock_diagnose_running =
  Keyfender.Json.
    {
      clusterLogs = [];
      clusterSnapshot =
        Some
          {
            hash = 42;
            revision = 0x42;
            totalKey = 4242;
            totalSize = 0x4242;
            version = Some "3.6";
          };
      clusterState =
        { exited = None; stopped = None; signaled = None; running = true };
    }

let mock_diagnose_ok =
  let open Hsm in
  function Diagnose -> DiagnoseResult mock_diagnose_running | _ -> EmptyResult

let mock_diagnose_error =
  Keyfender.Json.
    {
      clusterLogs = [];
      clusterSnapshot =
        Some
          {
            hash = 42;
            revision = 0x42;
            totalKey = 4242;
            totalSize = 0x4242;
            version = Some "3.6";
          };
      clusterState =
        { exited = Some 1; stopped = None; signaled = None; running = false };
    }

let mock_diagnose_failed = function
  | Hsm.Diagnose -> Hsm.DiagnoseResult mock_diagnose_error
  | _ -> Hsm.EmptyResult

let inject_failure kv =
  Lwt_main.run
    (let open Lwt_result.Infix in
     (* sent two failure events separated in time by at least the failure
       threshold, so we actually transition to Failed *)
     Kv_platform.inject_health_event kv (`Disconnected `Timeout) >>= fun () ->
     Kv_platform.inject_health_event ~timestamp:(Duration.of_sec 120) kv
       (`Disconnected `Timeout))
  |> Logs.on_error ~pp:Kv_platform.pp_write_error ~use:(fun _ ->
      failwith "error injecting health event")

let failed_mock ?(provisioned = true) () =
  let kv, t =
    if provisioned then operational_mock_with_mbox'' mock_diagnose_failed
    else unprovisioned_mock_with_mbox mock_diagnose_failed
  in
  inject_failure kv;
  t

let health_diagnose_operational_ok =
  Alcotest.test_case
    "a request for /health/diagnose with authentication will produce a HTTP \
     200 with valid JSON when operational"
    `Quick
  @@ fun () ->
  let hsm_state = operational_mock_with_mbox' mock_diagnose_ok in
  let headers = auth_header "admin" "test1Passphrase" in
  let open Keyfender.Json in
  let test () =
    request ~hsm_state ~headers "/health/diagnose"
    |> returns_json_equal ~with_status:`OK diagnose_data_of_yojson
         diagnose_data_to_yojson ~expected:mock_diagnose_running
  in
  (* call it twice in a row to ensure we haven't forgotten the recursive call to the handler *)
  test ();
  test ()

let health_diagnose_operational_auth_required =
  Alcotest.test_case
    "a request for /health/diagnose without authentication will produce a HTTP \
     401 when operational"
    `Quick
  @@ fun () ->
  let hsm_state = operational_mock_with_mbox' mock_diagnose_ok in
  request ~hsm_state "/health/diagnose"
  |> returns_empty ~with_status:`Unauthorized

let health_diagnose_failed_unauth_ok =
  Alcotest.test_case
    "a request for /health/diagnose without authentication will produce a HTTP \
     200 when failed"
    `Quick
  @@ fun () ->
  let open Keyfender.Json in
  let hsm_state = failed_mock () in
  request ~hsm_state "/health/diagnose"
  |> returns_json_equal ~with_status:`OK diagnose_data_of_yojson
       diagnose_data_to_yojson ~expected:mock_diagnose_error

let health_diagnose_failed_auth_ok =
  (* authentication attempt will be ignored *)
  Alcotest.test_case
    "a request for /health/diagnose with authentication will produce a HTTP \
     200 when failed"
    `Quick
  @@ fun () ->
  let hsm_state = failed_mock () in
  let headers = auth_header "admin" "test1Passphrase" in
  let open Keyfender.Json in
  request ~headers ~hsm_state "/health/diagnose"
  |> returns_json_equal ~with_status:`OK diagnose_data_of_yojson
       diagnose_data_to_yojson ~expected:mock_diagnose_error

let provision_json =
  {| {
  "unlockPassphrase": "UnlockPassphrase",
  "adminPassphrase": "Administrator",
  "systemTime": "2018-10-30T11:20:50Z"
} |}

let provision_ok =
  Alcotest.test_case
    "an initial provision request is successful (state transition to \
     operational, HTTP response 204)"
    `Quick (fun () ->
      let body = `String provision_json in
      let hsm_state =
        request
          ~expect:(debug "caching config to the platform")
          ~hsm_state:(booted_mock ()) ~body ~meth:`POST "/provision"
        |> returns_empty' ~with_status:`No_content
      in
      Alcotest.(
        check bool "new state operational" true
          (Hsm.state hsm_state = `Operational)))

let provision_error_malformed_request =
  "an initial provision request with invalid json returns a malformed request \
   with 400"
  @? fun () ->
  let body = `String ("hallo" ^ provision_json) in
  match request ~hsm_state:(booted_mock ()) ~body ~meth:`POST "/provision" with
  | hsm_state, Some (`Bad_request, _, _, _) ->
      Hsm.state hsm_state = `Unprovisioned
  | _ -> false

let provision_error_precondition_failed =
  "an initial provision request is successful, a subsequent provision fails \
   with 412"
  @? fun () ->
  let body = `String provision_json in
  match
    request
      ~expect:(debug "caching config to the platform")
      ~hsm_state:(booted_mock ()) ~body ~meth:`POST "/provision"
  with
  | hsm_state, Some (`No_content, _, _, _) -> (
      match request ~hsm_state ~body ~meth:`POST "/provision" with
      | _, Some (`Precondition_failed, _, _, _) -> true
      | _ -> false)
  | _ -> false

let system_info_ok =
  "a request for /system/info with authenticated user returns 200" @? fun () ->
  match
    request ~hsm_state:(operational_mock ()) ~headers:admin_headers
      "/system/info"
  with
  | hsm_state, Some (`OK, _, `String body, _) ->
      String.equal body @@ Yojson.Safe.to_string
      @@ Keyfender.Json.system_info_to_yojson
      @@ Hsm.System.system_info hsm_state
  | _ -> false

let system_info_error_authentication_required =
  "a request for /system/info without authenticated user returns 401"
  @? fun () ->
  match request ~hsm_state:(operational_mock ()) "/system/info" with
  | _, Some (`Unauthorized, _, _, _) -> true
  | _ -> false

let system_info_error_precondition_failed =
  "a request for /system/info in unprovisioned state fails with 412"
  @? fun () ->
  match request "/system/info" with
  | _, Some (`Precondition_failed, _, _, _) -> true
  | _ -> false

let system_info_error_forbidden =
  "a request for /system/info with authenticated operator returns 403"
  @? fun () ->
  match
    request ~hsm_state:(operational_mock ())
      ~headers:(auth_header "operator" "test2Passphrase")
      "/system/info"
  with
  | _, Some (`Forbidden, _, _, _) -> true
  | _ -> false

let system_reboot_ok =
  "a request for /system/reboot with authenticated user returns 200"
  @? fun () ->
  let hsm_state = operational_mock_with_mbox () in
  match admin_post_request ~hsm_state "/system/reboot" with
  | _, Some (`No_content, _, _, _) -> true
  | _ -> false

let system_reboot_namespaced_fails =
  "a request for /system/reboot with namespaced user returns 403" @? fun () ->
  match
    request ~meth:`POST ~hsm_state:(operational_mock ())
      ~headers:subadmin_headers "/system/reboot"
  with
  | _, Some (`Forbidden, _, _, _) -> true
  | _ -> false

let system_shutdown_ok =
  "a request for /system/shutdown with authenticated user returns 200"
  @? fun () ->
  let hsm_state = operational_mock_with_mbox () in
  match admin_post_request ~hsm_state "/system/shutdown" with
  | _, Some (`No_content, _, _, _) -> true
  | _ -> false

let system_shutdown_namespaced_fails =
  "a request for /system/shutdown with namespaced user returns 403" @? fun () ->
  match
    request ~meth:`POST ~hsm_state:(operational_mock ())
      ~headers:subadmin_headers "/system/shutdown"
  with
  | _, Some (`Forbidden, _, _, _) -> true
  | _ -> false

let system_shutdown_operational_requires_auth =
  "a request for /system/shutdown in Operational state is rejected without \
   authentication"
  @? fun () ->
  match
    request ~meth:`POST ~hsm_state:(operational_mock ()) "/system/shutdown"
  with
  | _, Some (`Unauthorized, _, _, _) -> true
  | _ -> false

let system_shutdown_unprovisioned_no_auth =
  "a request for /system/shutdown in Unprovisioned state works without \
   authentication"
  @? fun () ->
  match request ~meth:`POST "/system/shutdown" with
  | _, Some (`No_content, _, _, _) -> true
  | _ -> false

let system_shutdown_locked_no_auth =
  "a request for /system/shutdown in Locked state works without authentication"
  @? fun () ->
  match request ~meth:`POST ~hsm_state:(locked_mock ()) "/system/shutdown" with
  | _, Some (`No_content, _, _, _) -> true
  | _ -> false

let system_factory_reset_ok =
  "a request for /system/factory-reset with authenticated user returns 200"
  @? fun () ->
  let hsm_state = operational_mock_with_mbox () in
  match admin_post_request ~hsm_state "/system/factory-reset" with
  | _, Some (`No_content, _, _, _) -> true
  | _ -> false

let system_factory_reset_namespaced_fails =
  "a request for /system/factory-reset with namespaced user returns 403"
  @? fun () ->
  match
    request ~meth:`POST ~hsm_state:(operational_mock ())
      ~headers:subadmin_headers "/system/factory-reset"
  with
  | _, Some (`Forbidden, _, _, _) -> true
  | _ -> false

let system_factory_reset_failed_ok =
  Alcotest.test_case
    "a request for /system/factory-reset in the failed state produces 204 with \
     the 'unlock' user and the unlock passphrase"
    `Quick
  @@ fun () ->
  let hsm_state = failed_mock () in
  let headers = auth_header "unlock" "unlockPassphrase" in
  request ~meth:`POST ~headers ~hsm_state "/system/factory-reset"
  |> returns_empty ~with_status:`No_content

let system_factory_reset_failed_no_passphrase_ok =
  Alcotest.test_case
    "a request for /system/factory-reset in the failed state produces 204 with \
     the 'unlock' user and password if no unlock passphrase was ever set"
    `Quick
  @@ fun () ->
  let hsm_state = failed_mock ~provisioned:false () in
  request ~meth:`POST ~hsm_state "/system/factory-reset"
  |> returns_empty ~with_status:`Unauthorized;
  let headers = auth_header "unlock" "wrongPassphrase" in
  request ~meth:`POST ~headers ~hsm_state "/system/factory-reset"
  |> returns_empty ~with_status:`Unauthorized;
  Keyfender.Rate_limit.reset_all ();
  let headers = auth_header "unlock" "unlock" in
  request ~meth:`POST ~headers ~hsm_state "/system/factory-reset"
  |> returns_empty ~with_status:`No_content

let system_factory_reset_failed_unauthenticated_fails =
  Alcotest.test_case
    "a request for /system/factory-reset in the failed state produces 401 \
     without the 'unlock' user and the unlock passphrase"
    `Quick
  @@ fun () ->
  let hsm_state = failed_mock () in
  let post headers =
    Keyfender.Rate_limit.reset_all ();
    request ~meth:`POST ~headers ~hsm_state "/system/factory-reset"
    |> returns_empty ~with_status:`Unauthorized
  in
  post Cohttp.Header.(init ());
  post admin_headers;
  post (auth_header "unlock" "wrongPassphrase")

let update_key =
  {|-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDHuCF+uj5UR6li
bLZXsc+fk9JF2YbPF7BymbPFO2tnXQHKBsSqE+wCvh9Yj2kbuJFfN7NrsMyOtCm3
Mqx9LLp0EWZIRl6v6EnG452EEb8VfqmPBGtmls5DHKv5pOUTeObZc/XYKrHTCxgY
igmVYdsZv3QgDH3Ol1hCAeglnjHmKazm+juHem48TJXJwkfl8wEH2H7YHFzgHFo8
oybXklHUHtOgHeDXpIljYHW39qo2apIFkLgc/V8K5JsGbzc6CpGF2TU/qv++o5Uq
vFW6kOoqR1x/91EGJBqUn21BtVuz045h9Dqfbka8lO8a2o4S6CCK3fa1XXolcJmO
dh48C+03AgMBAAECggEAYgLo3SpFIFMyuwyix5KJU8TVclX4JHV5sCPh5y7r3IP2
NtDvfo/cSNRIyctHR8ViAhpxwK25FWcw+aiyoZNrxT4stddi7GzQl/xn9sJGxiOs
znTayDPF8YWGmDLmAJJap+iSg40gS3OsVY6YeWjWf2JHeNroepQnSe1podxqnIqE
jwohzFfFMdRQRFZKmdjxKfLNbSjZ1kIgN6w0lky00l9N8999v6SU+0lvCNVtLB7G
lmmyTBeTXM033Zr3adUXObCPDc5RdyvU66Ubvso41d8KuQQyr+oWdnm/0yJvBEVz
bQ5B8D7mmaQNLpwwx56MlnwtRnpCu6Z1PSsXwOnMkQKBgQD1rLH4NLjNh3r842wz
PjpvE4WhizaMcyZLo7W0+eUj4ceZ7Zw4pLU1zUQB3cCYAHNRz1VQpupxEkiGdGaj
vq4dr0WE/qFzB63tM4aRg2TFQAd9c6ME1L/une5WpDG6jd4Q46cWoj914O5suKjA
q55xcgauy7hP9M8NknqEJypWNQKBgQDQHPwtbig3UrIHP3buTeAfLy2R/GgvqaFc
qvHmcJILO9bxt13HFuoBJAuXYeN/QynWSmI96csKt/TTY8wCtFUrPU57HLbWlbWk
uOa3Lacj+ZzaEJ7FXt3rnOeT/VCrlfbUcO550otE39UA26YRD/27F4+xeBRujHHY
Xlyz81ezOwKBgQDU8A6BuBDF9Dvhna1W7QTw6dbVojhxnA0BWrBQYJj/dN7wyEaz
we9e5r+fbnlURm+t5StpcIOb5eD+yT19h/SaviRfleSSM4HJKvPkhCJ/5XOYhPYz
ZcPGKxU9+6suq3Bi6y8UKyUeIwwFKDj8ZsQ6SD8KmoDyrJoahW+zw86qUQKBgFNY
+Godbv/RH7mlYjVIfRUgKOkJpJRKJHTfhafbt7HGEmyWGnmspKU2UWocaydBt9S5
z6SqKIYvbF7o3gDLRjzd/btyoYtJRAkngEcmgoT26CmxdFTpjIlbOqfbUN6XXdZx
MCEcAGjiGAWS8mxs8hpm8kaKJ+yqVMHp8MilEZ+XAoGBANiqyXB3ONoSEgpVMYpA
m4NUCkaDONP6/r9U10c+ZGqdDQqdGalG5mY8Vq2h8JvmalfA1Q7SqCdWKHtMT0Sx
hKHPVcjl0CKq2SyddQ63uuaKDnrVDRCEO9o9J521GgoGAwPMwI4XqN+JyQgCMVOg
z7vvltQ9fOTqe29fERS2ASgq
-----END PRIVATE KEY-----|}
  |> X509.Private_key.decode_pem
  |> function
  | Ok (`RSA key) -> key
  | Ok _ -> invalid_arg "not an RSA key"
  | Error (`Msg m) -> invalid_arg m

let prefix_and_pad s =
  let pad = String.make (512 - String.length s) '\000' in
  String.concat "" [ "\000\000\000\001"; s; pad ]

let sign_update u =
  let signature =
    Mirage_crypto_pk.Rsa.PKCS1.sign ~hash:`SHA256 ~key:update_key (`Message u)
  in
  let length = String.length signature in
  let len_buf = Bytes.create 3 in
  Bytes.set_uint8 len_buf 0 (length lsr 16);
  Bytes.set_uint16_be len_buf 1 (length land 0xffff);
  "_NETHSM_UPDATE_\x00" ^ Bytes.unsafe_to_string len_buf ^ signature

let system_update_ok =
  "a request for /system/update with authenticated user returns 200"
  @? fun () ->
  let body =
    let data = prefix_and_pad "binary data is here" in
    let update = "\000\000\018A new system image\000\000\0039.0" ^ data in
    `String (sign_update update ^ update)
  in
  let hsm_state = operational_mock_with_mbox () in
  match admin_post_request ~body ~hsm_state "/system/update" with
  | hsm_state, Some (`OK, _, `String release_notes, _) ->
      String.equal "{\"releaseNotes\":\"A new system image\"}" release_notes
      && Hsm.state hsm_state = `Operational
  | _ -> false

let system_update_namespaced_fails =
  "a request for /system/update with namespaced user returns 403" @? fun () ->
  let body =
    let data = prefix_and_pad "binary data is here" in
    let update = "\000\000\018A new system image\000\000\0039.0" ^ data in
    `String (sign_update update ^ update)
  in
  match
    request ~body ~meth:`POST ~hsm_state:(operational_mock ())
      ~headers:subadmin_headers "/system/update"
  with
  | _, Some (`Forbidden, _, _, _) -> true
  | _ -> false

let system_update_signature_mismatch =
  "a request for /system/update with authenticated user and bad signature \
   returns 400"
  @? fun () ->
  let body =
    let data = prefix_and_pad "binary data is here" in
    let update = "\000\000\018A new system image\000\000\0039.0" ^ data in
    let signature = sign_update (update ^ "\000") in
    `String (signature ^ update)
  in
  let hsm_state = operational_mock_with_mbox () in
  match admin_post_request ~body ~hsm_state "/system/update" with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let system_update_too_much_data =
  "a request for /system/update with authenticated user and too much data \
   returns 400"
  @? fun () ->
  let body =
    let data = prefix_and_pad "binary data is here" ^ "\000" in
    let update = "\000\000\018A new system image\000\000\0039.0" ^ data in
    let signature = sign_update update in
    `String (signature ^ update)
  in
  let hsm_state = operational_mock_with_mbox () in
  match admin_post_request ~body ~hsm_state "/system/update" with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let system_update_too_few_data =
  "a request for /system/update with authenticated user and too few data \
   returns 400"
  @? fun () ->
  let body =
    let data =
      let d = prefix_and_pad "binary data is here" in
      String.sub d 0 (pred (String.length d))
    in
    let update = "\000\000\018A new system image\000\000\0039.0" ^ data in
    let signature = sign_update update in
    `String (signature ^ update)
  in
  let hsm_state = operational_mock_with_mbox () in
  match admin_post_request ~body ~hsm_state "/system/update" with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let system_update_invalid_data =
  "a request for /system/update with invalid data fails." @? fun () ->
  let body =
    `String
      "\000\000\003signature too long\000\000\018A new system \
       image\000\000\0039.0binary data is here"
  in
  let hsm_state = operational_mock_with_mbox () in
  match admin_post_request ~body ~hsm_state "/system/update" with
  | hsm_state, Some (`Bad_request, _, `String body, _) ->
      Logs.info (fun m -> m "Update with invalid data returned %s" body);
      Hsm.state hsm_state = `Operational
  | _ -> false

let system_update_platform_bad =
  "a request for /system/update with bad platform." @? fun () ->
  let expect = warning "during update, platform reported platform bad" in
  let body =
    let data = prefix_and_pad "binary data is here" in
    let update = "\000\000\018A new system image\000\000\0039.0" ^ data in
    `String (sign_update update ^ update)
  in
  let hsm_state =
    operational_mock
      ~mbox:(fun o mbox ->
        Lwt.async (fun () ->
            let rec go () = Lwt_mvar.take o >>= fun _ -> go () in
            go ());
        Lwt.async (fun () ->
            Lwt_mvar.put mbox (Ok EmptyResult) >>= fun () ->
            Lwt_mvar.put mbox (Error "platform bad"));
        Lwt.return_unit)
      ()
  in
  match admin_post_request ~expect ~hsm_state ~body "/system/update" with
  | hsm_state, Some (`Bad_request, _, _, _) ->
      Hsm.state hsm_state = `Operational
  | _ -> false

let system_update_version_downgrade =
  "a request for /system/update trying to send an older software fails."
  @? fun () ->
  let body =
    let data = prefix_and_pad "binary data is here" in
    let update = "\000\000\018A new system image\000\000\004-1.5" ^ data in
    let signature = sign_update update in
    `String (signature ^ update)
  in
  let hsm_state = operational_mock_with_mbox () in
  match admin_post_request ~body ~hsm_state "/system/update" with
  | hsm_state, Some (`Conflict, _, `String body, _) ->
      Logs.info (fun m ->
          m "Update with older software version returned %s" body);
      Hsm.state hsm_state = `Operational
  | _ -> false

let multipart_log =
  {|test_dispatch.exe: [DEBUG] Partial state of the multipart/form stream.
test_dispatch.exe: [DEBUG] Capacity of the internal queue: 4096 byte(s).
test_dispatch.exe: [DEBUG] Length of the internal queue: 0 byte(s).
test_dispatch.exe: [DEBUG] Decode a 8-bit part.
test_dispatch.exe: [DEBUG] Decode a 8-bit part.
test_dispatch.exe: [DEBUG] Partial state of the multipart/form stream.
test_dispatch.exe: [DEBUG] End of input.
test_dispatch.exe: [DEBUG] Remain one payload: "\r\n--------------------------eb790219f130e103--\r\n"
|}

let system_update_commit_ok =
  "a request for /system/commit-update with authenticated user returns 200"
  @? fun () ->
  let body =
    let data = prefix_and_pad "binary data is here" in
    let update = "\000\000\018A new system image\000\000\0039.0" ^ data in
    let signature = sign_update update in
    `String (signature ^ update)
  and hsm_state = operational_mock_with_mbox () in
  match admin_post_request ~hsm_state ~body "/system/update" with
  | hsm_state, Some (`OK, _, _, _) -> (
      match admin_post_request ~hsm_state "/system/commit-update" with
      | _, Some (`No_content, _, _, _) -> true
      | _ -> false)
  | _ -> false

let system_update_commit_namespaced_fails =
  "a request for /system/commit-update with namespaced user returns 403"
  @? fun () ->
  match
    request ~meth:`POST ~hsm_state:(operational_mock ())
      ~headers:subadmin_headers "/system/commit-update"
  with
  | _, Some (`Forbidden, _, _, _) -> true
  | _ -> false

let system_update_commit_fail =
  "a request for /system/commit-update without an image previously uploaded \
   fails."
  @? fun () ->
  match admin_post_request "/system/commit-update" with
  | _, Some (`Precondition_failed, _, _, _) -> true
  | _ -> false

let system_update_cancel_ok =
  "a request for /system/cancel-update with authenticated user returns 200"
  @? fun () ->
  let body =
    let data = prefix_and_pad "binary data is here" in
    let update = "\000\000\018A new system image\000\000\0039.0" ^ data in
    let signature = sign_update update in
    `String (signature ^ update)
  in
  let hsm_state = operational_mock_with_mbox () in
  match admin_post_request ~hsm_state ~body "/system/update" with
  | hsm_state, Some (`OK, _, _, _) -> (
      match admin_post_request ~hsm_state "/system/cancel-update" with
      | _, Some (`No_content, _, _, _) -> true
      | _ -> false)
  | _ -> false

let system_update_cancel_namespaced_fails =
  "a request for /system/cancel-update with namespaced user returns 403"
  @? fun () ->
  let body =
    let data = prefix_and_pad "binary data is here" in
    let update = "\000\000\018A new system image\000\000\0039.0" ^ data in
    let signature = sign_update update in
    `String (signature ^ update)
  in
  match
    request ~body ~meth:`POST ~hsm_state:(operational_mock ())
      ~headers:subadmin_headers "/system/cancel-update"
  with
  | _, Some (`Forbidden, _, _, _) -> true
  | _ -> false

let system_backup_and_restore_ok =
  Alcotest.test_case "a request for /system/restore succeeds" `Quick (fun () ->
      let backup_passphrase = "backup passphrase" in
      let passphrase =
        Printf.sprintf "{ \"newPassphrase\" : %S, \"currentPassphrase\":\"\" }"
          backup_passphrase
      in
      let hsm_state =
        hsm_with_key ~mbox:happy_mbox ~and_namespace:"namespace1" ()
      in
      let hsm_state =
        admin_put_request ~hsm_state ~body:(`String passphrase)
          "/config/backup-passphrase"
        |> returns_empty' ~with_status:`No_content
      in
      let headers = auth_header "backup" "backupUserPassphrase" in
      let s =
        request ~meth:`POST ~hsm_state ~headers "/system/backup"
        |> returns_stream ~with_status:`OK
      in

      let arguments =
        Yojson.Safe.to_string
          (Keyfender.Json.restore_req_to_yojson
             ({
                backupPassphrase = Some backup_passphrase;
                systemTime = Some (Ptime.to_rfc3339 Ptime.epoch);
              }
               : Keyfender.Json.restore_req))
      in
      let backup_data =
        String.concat "" (Lwt_main.run (Lwt_stream.to_list s))
      in
      let content_type, body =
        create_multipart_request
          [ ("arguments", arguments); ("backup_data", backup_data) ]
      in
      let expect =
        multipart_log
        ^ info "no config re-encrypt needed"
        ^ debug "caching config to the platform"
      in
      let hsm_state' =
        request ~hsm_state:(booted_mock ()) ~expect ~meth:`POST ~content_type
          ~body:(`String body) "/system/restore"
        |> returns_empty' ~with_status:`No_content
      in
      Alcotest.(
        check bool "post restore is locked" true (Hsm.state hsm_state' = `Locked));
      let unlock_json = {|{ "passphrase": "unlockPassphrase" }|} in
      let expect = debug "caching config to the platform" in
      let hsm_state'' =
        request ~meth:`POST ~body:(`String unlock_json) ~hsm_state:hsm_state'
          ~expect "/unlock"
        |> returns_empty' ~with_status:`No_content
      in
      Alcotest.(
        check bool "post unlock is operational" true
          (Hsm.state hsm_state'' = `Operational));
      (* The encrypted values for the time_offset differ before and after
         restore even though we're passing the same time offset (epoch), because
         the nonce is randomly generated in each case. *)
      let except_key_values =
        [
          Mirage_kv.Key.(
            empty / "local" / platform.deviceId / "config" / "time-offset");
        ]
      in
      Lwt_main.run (Hsm.assert_equal ~except_key_values hsm_state hsm_state'');
      let headers = auth_header "backup" "backupUserPassphrase" in
      request ~meth:`POST ~hsm_state ~headers "/system/backup"
      |> returns_stream ~with_status:`OK
      |> ignore)

let readfile filename =
  let fd = Unix.openfile filename [ Unix.O_RDONLY ] 0 in
  let filesize = (Unix.stat filename).Unix.st_size in
  let buf = Bytes.create filesize in
  let rec read off =
    if off = filesize then ()
    else
      let bytes_read = Unix.read fd buf off (filesize - off) in
      read (bytes_read + off)
  in
  read 0;
  Unix.close fd;
  `String (Bytes.to_string buf)

[@@@warning "-21"]

let system_restore_v0_backup_unattended ~changed_devkey =
  let backup_passphrase = "backupPassphrase" in
  let arguments =
    Yojson.Safe.to_string
      (Keyfender.Json.restore_req_to_yojson
         ({
            backupPassphrase = Some backup_passphrase;
            systemTime = Some (Ptime.to_rfc3339 Ptime.epoch);
          }
           : Keyfender.Json.restore_req))
  in
  let old_backup_path = "v3.1_backup_full.bin" in
  let (`String backup_data) = readfile old_backup_path in
  let content_type, body =
    create_multipart_request
      [ ("arguments", arguments); ("backup_data", backup_data) ]
  in
  let expect =
    multipart_log
    ^ info "Applying migrations."
    ^ info "Migrating config store from V0 to V1"
    ^ info
        "migrating /config/unlock-salt to /local/0000000000/config/unlock-salt"
    ^ info "migrating /config/backup-salt to /config/backup-salt"
    ^ info
        "need domain key to migrate /config/backup-salt! deferring to after \
         unlock"
    ^ info "migrating /config/backup-key to /config/backup-key"
    ^ info
        "need domain key to migrate /config/backup-key! deferring to after \
         unlock"
    ^ info
        "migrating /config/time-offset to /local/0000000000/config/time-offset"
    ^ info
        "migrating /config/certificate to /local/0000000000/config/certificate"
    ^ info
        "migrating /config/private-key to /local/0000000000/config/private-key"
    ^ info
        "migrating /config/unattended-boot to \
         /local/0000000000/config/unattended-boot"
    ^ info "migrating /config/log-config to /local/0000000000/config/log-config"
    ^ info "migrating /config/ip-config to /local/0000000000/config/ip-config"
    ^ info "migrating /config/version to /config/version"
    ^ info "Migrating domain key store from V0 to V1"
    ^ info
        "migrating /domain-key/attended to \
         /local/0000000000/domain-key/attended"
    ^ info
        "migrating /domain-key/unattended to \
         /local/0000000000/domain-key/unattended"
    ^ info "Migration done (2 deferred)"
  in
  let expect =
    expect
    ^ (if changed_devkey then
         info "Device Key changed." ^ info "Rewriting stored Domain Key."
       else "")
    ^ debug "removed deprecated time-offset key"
    ^ warning "skipping unattended boot until unlocked with the passphrase"
    ^ debug "caching config to the platform"
  in
  let hsm_state =
    if changed_devkey then
      let platform =
        {
          platform with
          deviceKey = "//////////////////////////////////////////8=";
        }
      in
      Lwt_main.run
        ( Kv_mem.connect () >>= Hsm.boot ~platform software_update_key
        >>= fun (y, o, m) ->
          happy_mbox o m >|= fun () -> y )
    else booted_mock ()
  in
  let hsm_state' =
    request ~hsm_state ~expect ~meth:`POST ~content_type ~body:(`String body)
      "/system/restore"
    |> returns_empty' ~with_status:`No_content
  in
  let unlock_json = {|{ "passphrase": "unlockPassphrase" }|} in
  let hsm_state =
    let expect =
      info "Applying post unlock migrations"
      ^ info "migrating /config/backup-key"
      ^ info "migrating /config/backup-salt"
      ^ debug "caching config to the platform"
    in
    Alcotest.(
      check bool "post restore is locked" true (Hsm.state hsm_state' = `Locked));
    request ~meth:`POST ~expect ~body:(`String unlock_json)
      ~hsm_state:hsm_state' "/unlock"
    |> returns_empty' ~with_status:`No_content
  in

  Alcotest.(
    check bool "post unlock is operational" true
      (Hsm.state hsm_state = `Operational));
  (* locking and unlocking again does not re-apply migrations *)
  let hsm_state =
    request ~meth:`POST ~headers:admin_headers ~hsm_state "/lock"
    |> returns_empty' ~with_status:`No_content
  in
  let hsm_state =
    request ~meth:`POST ~body:(`String unlock_json) ~hsm_state "/unlock"
    |> returns_empty' ~with_status:`No_content
  in
  let headers = auth_header "backup" "backupUserPassphrase" in
  request ~meth:`POST ~hsm_state ~headers "/system/backup"
  |> returns_stream ~with_status:`OK
  |> ignore

let system_restore_v0_backup_unattended_changed_devkey =
  Alcotest.test_case
    "a request for /system/restore with a v0 backup with unattended boot \
     configured succeeds on a differente device"
    `Quick (fun () -> system_restore_v0_backup_unattended ~changed_devkey:true)

let system_restore_v0_backup_unattended =
  Alcotest.test_case
    "a request for /system/restore with a v0 backup with unattended boot \
     configured succeeds on the same device"
    `Quick (fun () -> system_restore_v0_backup_unattended ~changed_devkey:false)

let system_restore_v0_backup ~changed_devkey =
  let backup_passphrase = "backupPassphrase" in
  let arguments =
    Yojson.Safe.to_string
      (Keyfender.Json.restore_req_to_yojson
         ({
            backupPassphrase = Some backup_passphrase;
            systemTime = Some (Ptime.to_rfc3339 Ptime.epoch);
          }
           : Keyfender.Json.restore_req))
  in
  let old_backup_path = "big_100k.bin" in
  let (`String backup_data) = readfile old_backup_path in
  let content_type, body =
    create_multipart_request
      [ ("arguments", arguments); ("backup_data", backup_data) ]
  in
  let expect =
    multipart_log
    ^ info "Applying migrations."
    ^ info "Migrating config store from V0 to V1"
    ^ info
        "migrating /config/unlock-salt to /local/0000000000/config/unlock-salt"
    ^ info "migrating /config/backup-salt to /config/backup-salt"
    ^ info
        "need domain key to migrate /config/backup-salt! deferring to after \
         unlock"
    ^ info "migrating /config/backup-key to /config/backup-key"
    ^ info
        "need domain key to migrate /config/backup-key! deferring to after \
         unlock"
    ^ info
        "migrating /config/time-offset to /local/0000000000/config/time-offset"
    ^ info
        "migrating /config/certificate to /local/0000000000/config/certificate"
    ^ info
        "migrating /config/private-key to /local/0000000000/config/private-key"
    ^ info "migrating /config/version to /config/version"
    ^ info "Migrating domain key store from V0 to V1"
    ^ info
        "migrating /domain-key/attended to \
         /local/0000000000/domain-key/attended"
    ^ info "Migration done (2 deferred)"
  in
  let expect =
    if changed_devkey then
      expect ^ info "Device Key changed."
      ^ info "Rewriting stored Domain Key."
      ^ debug "removed deprecated time-offset key"
      ^ debug "caching config to the platform"
    else
      expect
      ^ debug "removed deprecated time-offset key"
      ^ debug "caching config to the platform"
  in
  let hsm_state =
    if changed_devkey then
      let platform =
        {
          platform with
          deviceKey = "//////////////////////////////////////////8=";
        }
      in
      Lwt_main.run
        ( Kv_mem.connect () >>= Hsm.boot ~platform software_update_key
        >>= fun (y, o, m) ->
          happy_mbox o m >|= fun () -> y )
    else booted_mock ()
  in
  let hsm_state' =
    request ~hsm_state ~expect ~meth:`POST ~content_type ~body:(`String body)
      "/system/restore"
    |> returns_empty' ~with_status:`No_content
  in
  Alcotest.(
    check bool "post restore is locked" true (Hsm.state hsm_state' = `Locked));
  let unlock_json = {|{ "passphrase": "unlockPassphrase" }|} in
  let expect =
    info "Applying post unlock migrations"
    ^ info "migrating /config/backup-key"
    ^ info "migrating /config/backup-salt"
    ^ debug "caching config to the platform"
  in
  let hsm_state =
    request ~meth:`POST ~expect ~body:(`String unlock_json)
      ~hsm_state:hsm_state' "/unlock"
    |> returns_empty' ~with_status:`No_content
  in
  Alcotest.(
    check bool "post unlock is operational" true
      (Hsm.state hsm_state = `Operational));
  (* locking and unlocking again does not re-apply migrations *)
  let hsm_state =
    request ~meth:`POST ~headers:admin_headers ~hsm_state "/lock"
    |> returns_empty' ~with_status:`No_content
  in
  let hsm_state =
    request ~meth:`POST ~body:(`String unlock_json) ~hsm_state "/unlock"
    |> returns_empty' ~with_status:`No_content
  in
  let headers = auth_header "backup" "backupUserPassphrase" in
  request ~meth:`POST ~hsm_state ~headers "/system/backup"
  |> returns_stream ~with_status:`OK
  |> ignore

let system_restore_v0_backup_changed_devkey =
  Alcotest.test_case
    "a request for /system/restore with a large v0 backup succeeds on a device \
     with a different device key"
    `Quick (fun () -> system_restore_v0_backup ~changed_devkey:true)

let system_restore_v0_backup =
  Alcotest.test_case
    "a request for /system/restore with a large v0 backup succeeds" `Quick
    (fun () -> system_restore_v0_backup ~changed_devkey:false)

let system_restore_v0_backup_operational ~changed_devkey =
  let backup_passphrase = "backupPassphrase" in
  let arguments =
    Yojson.Safe.to_string
      (Keyfender.Json.restore_req_to_yojson
         ({
            backupPassphrase = Some backup_passphrase;
            systemTime = Some (Ptime.to_rfc3339 Ptime.epoch);
          }
           : Keyfender.Json.restore_req))
  in
  let old_backup_path = "big_100k.bin" in
  let (`String backup_data) = readfile old_backup_path in
  let content_type, body =
    create_multipart_request
      [ ("arguments", arguments); ("backup_data", backup_data) ]
  in
  let expect =
    multipart_log
    ^ info "Applying migrations."
    ^ info "Migrating config store from V0 to V1"
    ^ info
        "migrating /config/unlock-salt to /local/0000000000/config/unlock-salt"
    ^ info "migrating /config/backup-salt to /config/backup-salt"
    ^ info
        "need domain key to migrate /config/backup-salt! deferring to after \
         unlock"
    ^ info "migrating /config/backup-key to /config/backup-key"
    ^ info
        "need domain key to migrate /config/backup-key! deferring to after \
         unlock"
    ^ info "Migration done (2 deferred)"
    ^ info "Domain Key changed."
    ^ info "Rewriting stored Domain Key."
    ^ debug "caching config to the platform"
  in
  let hsm_state =
    if changed_devkey then
      let platform =
        {
          platform with
          deviceKey = "//////////////////////////////////////////8=";
        }
      in
      operational_mock_with_mbox ~platform ()
    else operational_mock_with_mbox ()
  in
  (* configure a backup passphrase before the restore. It should still be usable
     afterwards *)
  let passphrase =
    Printf.sprintf "{ \"newPassphrase\" : %S, \"currentPassphrase\":\"\" }"
      "backupUserPassphrase"
  in
  let hsm_state =
    admin_put_request ~hsm_state ~body:(`String passphrase)
      "/config/backup-passphrase"
    |> returns_empty' ~with_status:`No_content
  in
  let hsm_state' =
    request ~hsm_state ~headers:admin_headers ~expect ~meth:`POST ~content_type
      ~body:(`String body) "/system/restore"
    |> returns_empty' ~with_status:`No_content
  in
  Alcotest.(
    check bool "post restore is locked" true (Hsm.state hsm_state' = `Locked));
  let unlock_json = {|{ "passphrase": "unlockPassphrase" }|} in
  let expect =
    info "Applying post unlock migrations"
    ^ info "migrating /config/backup-key"
    ^ info "migrating /config/backup-salt"
    (* the restored unlock salt differs, so the failed-unlock digest is
       renewed *)
    ^ debug "caching config to the platform"
  in
  let hsm_state =
    request ~meth:`POST ~expect ~body:(`String unlock_json)
      ~hsm_state:hsm_state' "/unlock"
    |> returns_empty' ~with_status:`No_content
  in
  Alcotest.(
    check bool "post unlock is operational" true
      (Hsm.state hsm_state = `Operational));
  let headers = auth_header "backup" "backupUserPassphrase" in
  (* old backup key/salt should still be readable, even though we have changed
     domain key *)
  request ~meth:`POST ~hsm_state ~headers "/system/backup"
  |> returns_stream ~with_status:`OK
  |> ignore

let system_restore_v0_backup_operational_changed_devkey =
  Alcotest.test_case
    "a request for /system/restore with a large v0 backup succeeds on a device \
     with a different device key in an operational state"
    `Quick (fun () -> system_restore_v0_backup_operational ~changed_devkey:true)

let system_restore_v0_backup_operational =
  Alcotest.test_case
    "a request for /system/restore with a large v0 backup succeeds in an \
     operational state"
    `Quick (fun () ->
      system_restore_v0_backup_operational ~changed_devkey:false)

let system_restore_v0_backup_operational_unattended ~changed_devkey =
  let backup_passphrase = "backupPassphrase" in
  let arguments =
    Yojson.Safe.to_string
      (Keyfender.Json.restore_req_to_yojson
         ({
            backupPassphrase = Some backup_passphrase;
            systemTime = Some (Ptime.to_rfc3339 Ptime.epoch);
          }
           : Keyfender.Json.restore_req))
  in
  let old_backup_path = "v3.1_backup_full.bin" in
  let (`String backup_data) = readfile old_backup_path in
  let content_type, body =
    create_multipart_request
      [ ("arguments", arguments); ("backup_data", backup_data) ]
  in
  let expect =
    multipart_log
    ^ info "Applying migrations."
    ^ info "Migrating config store from V0 to V1"
    ^ info
        "migrating /config/unlock-salt to /local/0000000000/config/unlock-salt"
    ^ info "migrating /config/backup-salt to /config/backup-salt"
    ^ info
        "need domain key to migrate /config/backup-salt! deferring to after \
         unlock"
    ^ info "migrating /config/backup-key to /config/backup-key"
    ^ info
        "need domain key to migrate /config/backup-key! deferring to after \
         unlock"
    ^ info "Migration done (2 deferred)"
    ^ info "Domain Key changed."
    ^ info "Rewriting stored Domain Key."
    ^ info "Disabling unattended boot since domain key might have changed"
    ^ debug "caching config to the platform"
  in
  let hsm_state =
    if changed_devkey then
      let platform =
        {
          platform with
          deviceKey = "//////////////////////////////////////////8=";
        }
      in
      operational_mock_with_mbox ~platform ()
    else operational_mock_with_mbox ()
  in
  (* configure unattended boot before the restore, to see how the restore
     behaves afterwards *)
  let hsm_state =
    admin_put_request ~body:(`String {|{"status":"on"}|}) ~hsm_state
      "/config/unattended-boot"
    |> returns_empty' ~with_status:`No_content
  in
  (* configure a backup passphrase before the restore. It should still be usable
     afterwards *)
  let passphrase =
    Printf.sprintf "{ \"newPassphrase\" : %S, \"currentPassphrase\":\"\" }"
      "backupUserPassphrase"
  in
  let hsm_state =
    admin_put_request ~hsm_state ~body:(`String passphrase)
      "/config/backup-passphrase"
    |> returns_empty' ~with_status:`No_content
  in
  let hsm_state' =
    request ~hsm_state ~headers:admin_headers ~expect ~meth:`POST ~content_type
      ~body:(`String body) "/system/restore"
    |> returns_empty' ~with_status:`No_content
  in
  Alcotest.(
    check bool "post restore is locked" true (Hsm.state hsm_state' = `Locked));
  let unlock_json = {|{ "passphrase": "unlockPassphrase" }|} in
  let expect =
    info "Applying post unlock migrations"
    ^ info "migrating /config/backup-key"
    ^ info "migrating /config/backup-salt"
    (* the restored unlock salt differs, so the failed-unlock digest is
       renewed *)
    ^ debug "caching config to the platform"
  in
  let hsm_state =
    request ~meth:`POST ~expect ~body:(`String unlock_json)
      ~hsm_state:hsm_state' "/unlock"
    |> returns_empty' ~with_status:`No_content
  in
  Alcotest.(
    check bool "post unlock is operational" true
      (Hsm.state hsm_state = `Operational));
  let headers = auth_header "backup" "backupUserPassphrase" in
  (* old backup key/salt should still be readable, even though we have changed
     domain key *)
  request ~meth:`POST ~hsm_state ~headers "/system/backup"
  |> returns_stream ~with_status:`OK
  |> ignore

let system_restore_v0_backup_operational_unattended_changed_devkey =
  Alcotest.test_case
    "a request for /system/restore with a v0 backup with unattended mode \
     configured succeeds on a device with a different device key in an \
     operational state"
    `Quick (fun () ->
      system_restore_v0_backup_operational_unattended ~changed_devkey:true)

let system_restore_v0_backup_operational_unattended =
  Alcotest.test_case
    "a request for /system/restore with a v0 backup with unattended mode \
     configured succeeds in an operational state"
    `Quick (fun () ->
      system_restore_v0_backup_operational_unattended ~changed_devkey:false)

let system_backup_and_restore_no_backuppassphrase_fails =
  "a request for /system/restore w/o backupPassphrase fails" @? fun () ->
  let backup_passphrase = "backup passphrase" in
  let passphrase =
    Printf.sprintf "{ \"newPassphrase\" : %S, \"currentPassphrase\":\"\" }"
      backup_passphrase
  in
  let hsm_state =
    hsm_with_key ~mbox:happy_mbox ~and_namespace:"namespace1" ()
  in
  match
    admin_put_request ~hsm_state ~body:(`String passphrase)
      "/config/backup-passphrase"
  with
  | hsm_state, Some (`No_content, _, _, _) -> (
      let headers = auth_header "backup" "backupUserPassphrase" in
      match request ~meth:`POST ~hsm_state ~headers "/system/backup" with
      | _hsm_state, Some (`OK, _, `Stream s, _) -> (
          let arguments =
            Yojson.Safe.to_string
              (Keyfender.Json.restore_req_to_yojson
                 ({
                    backupPassphrase = None;
                    systemTime = Some (Ptime.to_rfc3339 Ptime.epoch);
                  }
                   : Keyfender.Json.restore_req))
          in
          let backup_data =
            String.concat "" (Lwt_main.run (Lwt_stream.to_list s))
          in
          let content_type, body =
            create_multipart_request
              [ ("arguments", arguments); ("backup_data", backup_data) ]
          in
          let expect =
            "test_dispatch.exe: [DEBUG] Partial state of the multipart/form \
             stream.\n\
             test_dispatch.exe: [DEBUG] Capacity of the internal queue: 4096 \
             byte(s).\n\
             test_dispatch.exe: [DEBUG] Length of the internal queue: 0 byte(s).\n\
             test_dispatch.exe: [DEBUG] Decode a 8-bit part.\n\
             test_dispatch.exe: [DEBUG] Decode a 8-bit part.\n"
          in
          match
            request ~hsm_state:(booted_mock ()) ~expect ~meth:`POST
              ~content_type ~body:(`String body) "/system/restore"
          with
          | _, Some (`Bad_request, _, `String b, _) ->
              Alcotest.(check string)
                "body" b {|{"message":"No backupPassphrase provided"}|};
              true
          | _ -> false)
      | _ -> false)
  | _ -> false

(* Plant a deprecated time-offset key as firmware before the S-Platform time
   sync stored it: the offset in seconds, encrypted with the early config store
   key. Returns the key. *)
let plant_time_offset ~(platform : Keyfender.Json.platform_data) store offset_s
    =
  let key =
    Mirage_kv.Key.(
      empty / "local" / platform.deviceId / "config" / "time-offset")
  in
  let data =
    let device_key = Base64.decode_exn platform.deviceKey in
    let config_device_key =
      Digestif.SHA256.(
        digest_string (device_key ^ "early_config_store") |> to_raw_string)
    in
    Keyfender.Crypto.encrypt Mirage_crypto_rng.generate
      ~key:(Keyfender.Crypto.GCM.of_secret config_device_key)
      ~adata:(Mirage_kv.Key.to_string key)
      (string_of_int offset_s)
  in
  Lwt_main.run (Kv_mem.set store key data) |> Result.get_ok;
  key

let system_backup_and_restore_changed_devkey ~with_time_offset
    ~also_change_devid =
  let backup_passphrase = "backup passphrase" in
  let passphrase =
    Printf.sprintf "{ \"newPassphrase\" : %S, \"currentPassphrase\":\"\" }"
      backup_passphrase
  in
  let kv, hsm_state = operational_mock_with_mbox'' (fun _ -> Hsm.EmptyResult) in
  (* a backup taken on firmware before the S-Platform time sync *)
  if with_time_offset then ignore (plant_time_offset ~platform kv 3600);
  let hsm_state =
    admin_put_request ~hsm_state ~body:(`String passphrase)
      "/config/backup-passphrase"
    |> returns_empty' ~with_status:`No_content
  in
  let headers = auth_header "backup" "backupUserPassphrase" in
  let s =
    request ~meth:`POST ~hsm_state ~headers "/system/backup"
    |> returns_stream ~with_status:`OK
  in
  let arguments =
    Yojson.Safe.to_string
      (Keyfender.Json.restore_req_to_yojson
         ({
            backupPassphrase = Some backup_passphrase;
            systemTime = Some (Ptime.to_rfc3339 Ptime.epoch);
          }
           : Keyfender.Json.restore_req))
  in
  let backup_data = String.concat "" (Lwt_main.run (Lwt_stream.to_list s)) in
  let content_type, body =
    create_multipart_request
      [ ("arguments", arguments); ("backup_data", backup_data) ]
  in
  let platform =
    { platform with deviceKey = "//////////////////////////////////////////8=" }
  in
  let platform =
    if also_change_devid then { platform with deviceId = "0000000001" }
    else platform
  in
  let kv_2 = Lwt_main.run (Kv_mem.connect ()) in
  let hsm_state_2 =
    Lwt_main.run
      ( Hsm.boot ~platform software_update_key kv_2 >>= fun (y, o, m) ->
        happy_mbox o m >|= fun () -> y )
  in
  let expect_change =
    let id = if also_change_devid then "0000000001" else "0000000000" in
    (if also_change_devid then
       info
         "different device: importing + re-encrypting local configs from \
          device 0000000000"
       ^ info
           "different device: removing all /local/0000000000/config keys \
            before writing in /local/0000000001/config"
     else info "device has been reset: re-encrypting local configs")
    ^ debug ("restoring /local/" ^ id ^ "/config/unlock-salt")
    ^ debug ("restoring /local/" ^ id ^ "/config/certificate")
    ^ debug ("restoring /local/" ^ id ^ "/config/private-key")
    ^ debug ("restoring /local/" ^ id ^ "/config/certificate-cluster")
    ^ debug ("restoring /local/" ^ id ^ "/config/private-key-cluster")
    ^
    if with_time_offset then
      debug ("restoring /local/" ^ id ^ "/config/time-offset")
      ^ debug "removed deprecated time-offset key"
    else ""
  in
  let expect =
    multipart_log ^ info "Device Key changed."
    ^ info "Rewriting stored Domain Key."
    ^ expect_change
    ^ debug "caching config to the platform"
  in
  let hsm_state' =
    request ~expect ~meth:`POST ~content_type ~body:(`String body)
      ~hsm_state:hsm_state_2 "/system/restore"
    |> returns_empty' ~with_status:`No_content
  in
  assert (Hsm.state hsm_state' = `Locked);
  (* the backup's time offset is not carried over to the restored device *)
  assert (
    Lwt_main.run
      (Kv_mem.exists kv_2
         Mirage_kv.Key.(
           empty / "local" / platform.deviceId / "config" / "time-offset"))
    = Ok None);
  let unlock_json = {|{ "passphrase": "unlockPassphrase" }|} in
  let expect = debug "caching config to the platform" in
  let hsm_state' =
    request ~meth:`POST ~body:(`String unlock_json) ~hsm_state:hsm_state'
      ~expect "/unlock"
    |> returns_empty' ~with_status:`No_content
  in
  assert (Hsm.state hsm_state' = `Operational);
  (* the new machine will have more keys correspondign to
     its own config values. The old config values will not
     be copied over *)
  let except_keys = [ (Mirage_kv.Key.v "/local/0000000000", `Dictionary) ] in
  Lwt_main.run
    (Hsm.assert_equal ~except_system_info:true ~except_keys
       ~allow_more_keys:true hsm_state hsm_state');
  let headers = auth_header "backup" "backupUserPassphrase" in
  request ~meth:`POST ~hsm_state ~headers "/system/backup"
  |> returns_stream ~with_status:`OK
  |> ignore

let system_backup_and_restore_changed_all =
  Alcotest.test_case
    "/system/restore with changed device key and changed device ID + unlock -> \
     operational"
    `Quick (fun () ->
      system_backup_and_restore_changed_devkey ~with_time_offset:false
        ~also_change_devid:true)

let system_backup_and_restore_changed_devkey_time_offset =
  Alcotest.test_case
    "/system/restore with changed device key and a deprecated time-offset in \
     the backup + unlock -> operational"
    `Quick (fun () ->
      system_backup_and_restore_changed_devkey ~with_time_offset:true
        ~also_change_devid:false)

let system_backup_and_restore_changed_all_time_offset =
  Alcotest.test_case
    "/system/restore with changed device key and device ID and a deprecated \
     time-offset in the backup + unlock -> operational"
    `Quick (fun () ->
      system_backup_and_restore_changed_devkey ~with_time_offset:true
        ~also_change_devid:true)

let system_backup_and_restore_changed_devkey =
  Alcotest.test_case
    "/system/restore with changed device key + unlock -> operational" `Quick
    (fun () ->
      system_backup_and_restore_changed_devkey ~with_time_offset:false
        ~also_change_devid:false)

let boot_migrates_deprecated_time_offset =
  "boot forwards a deprecated time-offset to S-Platform and removes it"
  @? fun () ->
  let store = Lwt_main.run (Kv_mem.connect ()) in
  let offset_s = 3600 in
  let key = plant_time_offset ~platform store offset_s in
  let received = ref None in
  let f = function
    | Hsm.Set_local_config conf -> received := conf.time_ms
    | _ -> ()
  in
  let key_present =
    Lwt_main.run
      ( Hsm.boot ~platform software_update_key store >>= fun (_, o, m) ->
        (* the mailboxes are only handled after boot returned, like in the
           unikernel; the migration must not block boot on them *)
        happy_mbox ~f o m >>= fun () ->
        let rec wait n =
          if n = 0 || Option.is_some !received then Lwt.return_unit
          else Lwt.pause () >>= fun () -> wait (n - 1)
        in
        wait 100 >>= fun () ->
        Lwt.pause () >>= fun () ->
        Kv_mem.exists store key >|= function Ok None -> false | _ -> true )
  in
  let expected_ms =
    Int64.of_float (Unix.gettimeofday () *. 1000.)
    |> Int64.add (Int64.of_int (offset_s * 1000))
  in
  (match !received with
  | None -> Alcotest.fail "no time sent to S-Platform"
  | Some ms ->
      let drift = Int64.abs (Int64.sub ms expected_ms) in
      Alcotest.(check bool)
        (Printf.sprintf "time sent to S-Platform is now + offset (drift %Ld ms)"
           drift)
        true (drift < 5_000L));
  not key_present

let system_backup_and_restore_unattended =
  Alcotest.test_case "/system/restore with unattended mode -> locked" `Quick
  @@ fun () ->
  let hsm_state = hsm_with_key ~mbox:happy_mbox () in
  let* hsm_state =
    admin_put_request ~body:(`String {|{"status":"on"}|}) ~hsm_state
      "/config/unattended-boot"
    |> Expect.no_content
  in
  let backup_passphrase = "backup passphrase" in
  let passphrase =
    Printf.sprintf "{ \"newPassphrase\" : %S, \"currentPassphrase\":\"\" }"
      backup_passphrase
  in
  let* hsm_state =
    admin_put_request ~hsm_state ~body:(`String passphrase)
      "/config/backup-passphrase"
    |> Expect.no_content
  in
  let headers = auth_header "backup" "backupUserPassphrase" in
  let* _hsm_state, s =
    request ~meth:`POST ~hsm_state ~headers "/system/backup" |> Expect.stream
  in
  (* restore *)
  let hsm_state, store =
    Lwt_main.run
      ( Kv_mem.connect () >>= fun store ->
        Hsm.boot ~platform software_update_key store >>= fun (y, o, m) ->
        happy_mbox o m >|= fun () -> (y, store) )
  in
  let* hsm_state =
    let arguments =
      Yojson.Safe.to_string
        (Keyfender.Json.restore_req_to_yojson
           ({
              backupPassphrase = Some backup_passphrase;
              systemTime = Some (Ptime.to_rfc3339 Ptime.epoch);
            }
             : Keyfender.Json.restore_req))
    in
    let backup_data = String.concat "" (Lwt_main.run (Lwt_stream.to_list s)) in
    let content_type, body =
      create_multipart_request
        [ ("arguments", arguments); ("backup_data", backup_data) ]
    in
    let expect =
      multipart_log
      ^ info "no config re-encrypt needed"
      ^ warning "skipping unattended boot until unlocked with the passphrase"
      ^ debug "caching config to the platform"
    in
    request ~expect ~meth:`POST ~content_type ~body:(`String body) ~hsm_state
      "/system/restore"
    |> Expect.no_content
  in
  Alcotest.(check string)
    "state" "locked"
    (Fmt.to_to_string Hsm.pp_state (Hsm.state hsm_state));
  let hsm_state =
    Lwt_main.run
      (Hsm.boot ~platform software_update_key store >|= fun (x, _, _) -> x)
  in
  Alcotest.(check string)
    "state" "locked"
    (Fmt.to_to_string Hsm.pp_state (Hsm.state hsm_state))

let system_partial_restore_keeps_unattended =
  Alcotest.test_case
    "/system/restore into an operational NetHSM with the same domain key keeps \
     unattended boot on"
    `Quick
  @@ fun () ->
  let hsm_state =
    admin_put_request ~body:(`String {|{"status":"on"}|})
      ~hsm_state:(hsm_with_key ~mbox:happy_mbox ())
      "/config/unattended-boot"
    |> returns_empty' ~with_status:`No_content
  in
  let backup_passphrase = "backup passphrase" in
  let hsm_state =
    admin_put_request ~hsm_state
      ~body:
        (`String
           (Printf.sprintf
              "{ \"newPassphrase\" : %S, \"currentPassphrase\":\"\" }"
              backup_passphrase))
      "/config/backup-passphrase"
    |> returns_empty' ~with_status:`No_content
  in
  let hsm_state, s =
    let headers = auth_header "backup" "backupUserPassphrase" in
    match request ~meth:`POST ~hsm_state ~headers "/system/backup" with
    | hsm_state, Some (`OK, _, `Stream s, _) -> (hsm_state, s)
    | _ -> Alcotest.fail "backup failed"
  in
  let arguments =
    Yojson.Safe.to_string
      (Keyfender.Json.restore_req_to_yojson
         ({ backupPassphrase = Some backup_passphrase; systemTime = None }
           : Keyfender.Json.restore_req))
  in
  let backup_data = String.concat "" (Lwt_main.run (Lwt_stream.to_list s)) in
  let content_type, body =
    create_multipart_request
      [ ("arguments", arguments); ("backup_data", backup_data) ]
  in
  let hsm_state =
    request
      ~expect:(multipart_log ^ info "no config re-encrypt needed")
      ~meth:`POST ~headers:admin_headers ~content_type ~body:(`String body)
      ~hsm_state "/system/restore"
    |> returns_empty' ~with_status:`No_content
  in
  request ~headers:admin_headers ~hsm_state "/config/unattended-boot"
  |> returns_string ~with_status:`OK
  |> Alcotest.(check string) "unattended boot" {|{"status":"on"}|}

let system_backup_and_restore_unattended_changed_devkey ~also_change_devid =
  let hsm_state = hsm_with_key ~mbox:happy_mbox () in
  let* hsm_state =
    admin_put_request ~body:(`String {|{"status":"on"}|}) ~hsm_state
      "/config/unattended-boot"
    |> Expect.no_content
  in
  let backup_passphrase = "backup passphrase" in
  let passphrase =
    Printf.sprintf "{ \"newPassphrase\" : %S, \"currentPassphrase\":\"\" }"
      backup_passphrase
  in
  let* hsm_state =
    admin_put_request ~hsm_state ~body:(`String passphrase)
      "/config/backup-passphrase"
    |> Expect.no_content
  in
  let headers = auth_header "backup" "backupUserPassphrase" in
  let* _hsm_state, s =
    request ~meth:`POST ~hsm_state ~headers "/system/backup" |> Expect.stream
  in
  (* restore *)
  let platform =
    {
      platform with
      deviceId = (if also_change_devid then "0000000001" else platform.deviceId);
      deviceKey = "//////////////////////////////////////////8=";
    }
  in
  let hsm_state, store =
    Lwt_main.run
      ( Kv_mem.connect () >>= fun store ->
        Hsm.boot ~platform software_update_key store >>= fun (y, o, m) ->
        happy_mbox o m >|= fun () -> (y, store) )
  in
  let changed_log =
    if also_change_devid then
      info
        "different device: importing + re-encrypting local configs from device \
         0000000000"
      ^ info
          "different device: removing all /local/0000000000/config keys before \
           writing in /local/0000000001/config"
      ^ debug "restoring /local/0000000001/config/unlock-salt"
      ^ debug "restoring /local/0000000001/config/certificate"
      ^ debug "restoring /local/0000000001/config/private-key"
      ^ debug "restoring /local/0000000001/config/certificate-cluster"
      ^ debug "restoring /local/0000000001/config/private-key-cluster"
      ^ debug "restoring /local/0000000001/config/unattended-boot"
    else
      info "device has been reset: re-encrypting local configs"
      ^ debug "restoring /local/0000000000/config/unlock-salt"
      ^ debug "restoring /local/0000000000/config/certificate"
      ^ debug "restoring /local/0000000000/config/private-key"
      ^ debug "restoring /local/0000000000/config/certificate-cluster"
      ^ debug "restoring /local/0000000000/config/private-key-cluster"
      ^ debug "restoring /local/0000000000/config/unattended-boot"
  in
  let* hsm_state =
    let expect =
      multipart_log ^ info "Device Key changed."
      ^ info "Rewriting stored Domain Key."
      ^ changed_log
      ^ warning "skipping unattended boot until unlocked with the passphrase"
      ^ debug "caching config to the platform"
    in
    let arguments =
      Yojson.Safe.to_string
        (Keyfender.Json.restore_req_to_yojson
           ({
              backupPassphrase = Some backup_passphrase;
              systemTime = Some (Ptime.to_rfc3339 Ptime.epoch);
            }
             : Keyfender.Json.restore_req))
    in
    let backup_data = String.concat "" (Lwt_main.run (Lwt_stream.to_list s)) in
    let content_type, body =
      create_multipart_request
        [ ("arguments", arguments); ("backup_data", backup_data) ]
    in
    request ~expect ~meth:`POST ~content_type ~body:(`String body) ~hsm_state
      "/system/restore"
    |> Expect.no_content
  in
  Alcotest.(check string)
    "state" "locked"
    (Fmt.to_to_string Hsm.pp_state (Hsm.state hsm_state));
  let hsm_state =
    Lwt_main.run
      (Hsm.boot ~platform software_update_key store >|= fun (x, _, _) -> x)
  in
  Alcotest.(check string)
    "state" "locked"
    (Fmt.to_to_string Hsm.pp_state (Hsm.state hsm_state))

let system_backup_and_restore_unattended_changed_all =
  Alcotest.test_case
    "/system/restore with unattended mode and new device key AND id -> locked"
    `Quick
  @@ fun () ->
  system_backup_and_restore_unattended_changed_devkey ~also_change_devid:true

let system_backup_and_restore_unattended_changed_devkey =
  Alcotest.test_case
    "/system/restore with unattended mode and new device key -> locked" `Quick
  @@ fun () ->
  system_backup_and_restore_unattended_changed_devkey ~also_change_devid:false

let system_backup_and_restore_operational_without_backuppassphrase =
  Alcotest.test_case
    "a request for /system/restore succeeds while operational without \
     backuppassphrase"
    `Quick
  @@ fun () ->
  let backup_passphrase = "backup passphrase" in
  let passphrase =
    Printf.sprintf "{ \"newPassphrase\" : %S, \"currentPassphrase\":\"\" }"
      backup_passphrase
  in
  let hsm_state = hsm_with_key ~and_namespace:"namespace1" () in
  let* hsm_state =
    admin_put_request ~hsm_state ~body:(`String passphrase)
      "/config/backup-passphrase"
    |> Expect.no_content
  in
  let headers = auth_header "backup" "backupUserPassphrase" in
  let* _hsm_state, s =
    request ~meth:`POST ~hsm_state ~headers "/system/backup" |> Expect.stream
  in
  let backup_data = String.concat "" (Lwt_main.run (Lwt_stream.to_list s)) in
  (* backup is done, let's remove a key and try to restore it *)
  let* hsm_state =
    let expect = info "removed (keyID)" in
    request ~expect ~meth:`DELETE ~hsm_state ~headers:admin_headers
      "/keys/keyID"
    |> Expect.no_content
  in
  (* restore *)
  let* hsm_state =
    let expect = multipart_log ^ info "no config re-encrypt needed" in
    let content_type, body =
      create_multipart_request
        [ ("arguments", "{}"); ("backup_data", backup_data) ]
    in
    request ~expect ~meth:`POST ~hsm_state ~headers:admin_headers ~content_type
      ~body:(`String body) "/system/restore"
    |> Expect.no_content
  in
  assert (Hsm.state hsm_state = `Operational);
  (* check that deleted keys are restored *)
  let* _ =
    request ~headers:admin_headers ~hsm_state "/keys/keyID" |> Expect.ok
  in
  ()

let system_backup_post_accept_header =
  "a request for /system/backup using 'Accept: application/octet-stream' \
   succeeds"
  @? fun () ->
  let backup_passphrase = "backup passphrase" in
  let passphrase =
    Printf.sprintf "{ \"newPassphrase\" : %S, \"currentPassphrase\":\"\" }"
      backup_passphrase
  in
  match
    admin_put_request ~body:(`String passphrase) "/config/backup-passphrase"
  with
  | hsm_state, Some (`No_content, _, _, _) -> (
      let headers =
        Header.add
          (auth_header "backup" "backupUserPassphrase")
          "Accept" "application/octet-stream"
      in
      match request ~meth:`POST ~hsm_state ~headers "/system/backup" with
      | _hsm_state, Some (`OK, _, `Stream _, _) -> true
      | _ -> false)
  | _ -> false

let system_update_from_file_ok =
  "a request for /system/update with authenticated user and update read from \
   disk returns 200"
  @? fun () ->
  let body = readfile "update.bin" in
  let hsm_state = operational_mock_with_mbox () in
  match admin_post_request ~hsm_state ~body "/system/update" with
  | hsm_state, Some (`OK, _, `String _, _) -> Hsm.state hsm_state = `Operational
  | _ -> false

let sign_update_ok =
  "a request for /system/update with authenticated user returns 200"
  @? fun () ->
  let returncode =
    Sys.command
      "../bin/sign_update.exe key.pem changes version update.bin \
       --output=signed_update.bin"
  in
  assert (returncode = 0);
  let body = readfile "signed_update.bin" in
  let hsm_state = operational_mock_with_mbox () in
  match admin_post_request ~hsm_state ~body "/system/update" with
  | hsm_state, Some (`OK, _, `String _, _) -> Hsm.state hsm_state = `Operational
  | _ -> false

let unlock_json = {|{ "passphrase": "test1234Passphrase" }|}

let unlock_ok =
  "a request for /unlock unlocks the HSM" @? fun () ->
  let expect = debug "caching config to the platform" in
  match
    request ~meth:`POST ~body:(`String unlock_json) ~hsm_state:(locked_mock ())
      ~expect "/unlock"
  with
  | hsm_state, Some (`No_content, _, _, _) -> Hsm.state hsm_state = `Operational
  | _ -> false

let unlock_failed =
  "a request for /unlock with the wrong passphrase fails" @? fun () ->
  let wrong_passphrase = {|{ "passphrase": "wrong" }|} in
  match
    request ~meth:`POST ~body:(`String wrong_passphrase)
      ~hsm_state:(locked_mock ()) "/unlock"
  with
  | hsm_state, Some (`Bad_request, _, _, _) -> Hsm.state hsm_state = `Locked
  | _ -> false

let unlock_failed_two =
  "a request for /unlock with the wrong passphrase fails" @? fun () ->
  let wrong_passphrase = {|{ "passphrase": "wrongwrongwrong" }|} in
  match
    request ~meth:`POST ~body:(`String wrong_passphrase)
      ~hsm_state:(locked_mock ()) "/unlock"
  with
  | hsm_state, Some (`Forbidden, _, _, _) -> Hsm.state hsm_state = `Locked
  | _ -> false

let unlock_twice =
  "the first request for /unlock unlocks the HSM, the second fails" @? fun () ->
  let expect = debug "caching config to the platform" in
  match
    request ~meth:`POST ~body:(`String unlock_json) ~hsm_state:(locked_mock ())
      ~expect "/unlock"
  with
  | hsm_state, Some (`No_content, _, _, _) -> (
      match
        request ~meth:`POST ~body:(`String unlock_json) ~hsm_state "/unlock"
      with
      | hsm', Some (`Precondition_failed, _, _, _) ->
          Hsm.state hsm' = `Operational
      | _ -> false)
  | _ -> false

let check_failed hsm_state =
  Alcotest.(check bool) "failed state" true (Hsm.state hsm_state = `Failed)

let boot_device_key_change_fails =
  Alcotest.test_case
    "booting with the config store of another device leads to the failed state"
    `Quick (fun () ->
      let kv =
        Lwt_main.run
          ( Kv_mem.connect () >>= fun kv ->
            Hsm.boot ~platform software_update_key kv >>= fun (state, o, m) ->
            happy_mbox o m >>= fun () ->
            Hsm.provision state ~unlock:"test1234Passphrase"
              ~admin:"test1Passphrase" Ptime.epoch
            >|= fun r ->
            assert (r = Ok ());
            kv )
      in
      let _hsm_state =
        Lwt_main.run
          (Hsm.boot ~platform software_update_key kv >|= fun (y, _, _) -> y)
      in
      let platform =
        {
          platform with
          deviceKey = "//////////////////////////////////////////8=";
        }
      in
      Lwt_main.run
        (Hsm.boot ~platform software_update_key kv >|= fun (y, _, _) -> y)
      |> check_failed)

(* Power loss during a join: the cluster data is there, but not yet the data
   of this device. *)
let boot_interrupted_join_factory_reset =
  Alcotest.test_case
    "after booting with incomplete local config, /system/factory-reset works \
     and a store health event does not end the failed state"
    `Quick
  @@ fun () ->
  let salt = "salt" in
  let pass_key = Keyfender.Crypto.key_of_passphrase ~salt "unlockPassphrase" in
  let platform =
    {
      platform with
      failedUnlockSalt = Some (Base64.encode_string salt);
      failedUnlockDigest =
        Some
          (Base64.encode_string
             (Keyfender.Crypto.failed_unlock_digest ~pass_key));
    }
  in
  let kv, hsm_state =
    Lwt_main.run
      ( Kv_mem.connect () >>= fun kv ->
        Hsm.boot ~platform software_update_key kv >>= fun (state, o, m) ->
        happy_mbox o m >>= fun () ->
        Hsm.provision state ~unlock:"unlockPassphrase" ~admin:"test1Passphrase"
          Ptime.epoch
        >>= fun r ->
        assert (r = Ok ());
        Kv_mem.remove kv
          (Mirage_kv.Key.v
             ("local/" ^ platform.deviceId ^ "/config/unlock-salt"))
        >>= fun r ->
        assert (r = Ok ());
        Hsm.boot ~platform software_update_key kv >>= fun (y, o, m) ->
        happy_mbox o m >|= fun () -> (kv, y) )
  in
  check_failed hsm_state;
  Lwt_main.run (Kv_platform.inject_health_event kv `Healthy)
  |> Result.iter_error (fun _ -> failwith "error injecting health event");
  check_failed hsm_state;
  let headers = auth_header "unlock" "unlockPassphrase" in
  request ~meth:`POST ~headers ~hsm_state "/system/factory-reset"
  |> returns_empty ~with_status:`No_content

let lock_ok =
  "a request for /lock locks the HSM" @? fun () ->
  match admin_post_request ~hsm_state:(operational_mock ()) "/lock" with
  | hsm_state, Some (`No_content, _, _, _) -> Hsm.state hsm_state = `Locked
  | _ -> false

let lock_failed =
  "a request for /lock with the wrong passphrase fails" @? fun () ->
  let headers = operator_headers in
  let hsm_state = operational_mock () in
  match request ~meth:`POST ~hsm_state ~headers "/lock" with
  | hsm_state, Some (`Forbidden, _, _, _) -> Hsm.state hsm_state = `Operational
  | _ -> false

let lock_nonroot_fails =
  "a request for /lock as a namespaced user fails fails" @? fun () ->
  let headers = subadmin_headers in
  let hsm_state = operational_mock () in
  match request ~meth:`POST ~hsm_state ~headers "/lock" with
  | hsm_state, Some (`Forbidden, _, _, _) -> Hsm.state hsm_state = `Operational
  | _ -> false

(* /config *)

let change_unlock_passphrase =
  "change unlock passphrase succeeds" @? fun () ->
  let change_passphrase =
    {|{ "newPassphrase" : "new passphrase", "currentPassphrase" : "unlockPassphrase" }|}
  in
  let unlock_passphrase = {|{ "passphrase" : "new passphrase" }|} in
  let hsm_state = operational_mock_with_mbox () in
  match
    admin_put_request ~hsm_state ~body:(`String change_passphrase)
      ~expect:(debug "caching config to the platform")
      "/config/unlock-passphrase"
  with
  | hsm_state, Some (`No_content, _, _, _) -> (
      Hsm.lock hsm_state;
      match
        request ~meth:`POST ~body:(`String unlock_passphrase) ~hsm_state
          "/unlock"
      with
      | hsm_state, Some (`No_content, _, _, _) ->
          Hsm.state hsm_state = `Operational
      | _ -> false)
  | _ -> false

let change_unlock_passphrase_empty =
  "change to empty unlock passphrase fails" @? fun () ->
  let passphrase = {|{ "passphrase" : "" }|} in
  match
    admin_put_request ~body:(`String passphrase) "/config/unlock-passphrase"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let get_unattended_boot_ok =
  "GET /config/unattended-boot succeeds" @? fun () ->
  let headers = admin_headers in
  match
    request ~headers ~hsm_state:(operational_mock ()) "/config/unattended-boot"
  with
  | _hsm_state', Some (`OK, _, `String body, _) -> body = {|{"status":"off"}|}
  | _ -> false

let unattended_boot_succeeds =
  Alcotest.test_case
    "unattended boot succeeds, but is skipped while S-Platform has no \
     failed-unlock digest"
    `Quick
  @@ fun () ->
  let store, hsm_state =
    Lwt_main.run
      ( Kv_mem.connect () >>= fun store ->
        Hsm.boot ~platform software_update_key store >>= fun (state, o, m) ->
        happy_mbox o m >>= fun () ->
        Hsm.provision state ~unlock:"unlockPassphrase" ~admin:"test1Passphrase"
          Ptime.epoch
        >|= fun _ -> (store, state) )
  in
  admin_put_request ~body:(`String {|{ "status" : "on" }|}) ~hsm_state
    "/config/unattended-boot"
  |> returns_empty ~with_status:`No_content;
  let boot platform =
    Lwt_main.run
      ( Hsm.boot ~platform software_update_key store >|= fun (hsm_state, _, _) ->
        Fmt.to_to_string Hsm.pp_state (Hsm.state hsm_state) )
  in
  Alcotest.(check string) "without digest" "locked" (boot platform);
  let platform =
    {
      platform with
      failedUnlockSalt = Some (Base64.encode_string "salt");
      failedUnlockDigest = Some (Base64.encode_string "digest");
    }
  in
  Alcotest.(check string) "with digest" "operational" (boot platform)

let get_config_tls_public_pem =
  "get tls public pem file succeeds" @? fun () ->
  let headers = admin_headers in
  match
    request ~hsm_state:(operational_mock ()) ~meth:`GET ~headers
      "/config/tls/public.pem"
  with
  | _, Some (`OK, _, _, _) -> true
  | _ -> false

let get_config_tls_cluster_ca_pem =
  Alcotest.test_case "get tls cluster CA succeeds (absent by default)" `Quick
    (fun () ->
      let headers = admin_headers in
      request ~hsm_state:(operational_mock ()) ~meth:`GET ~headers
        "/cluster/tls/ca.pem"
      |> returns_string ~with_status:`Not_found
      |> Alcotest.(
           check string "expected error"
             {|{"message":"cluster CA is absent unless configured"}|}))

let get_config_tls_cert_pem =
  "get tls cert pem file succeeds" @? fun () ->
  let headers = admin_headers in
  match
    request ~hsm_state:(operational_mock ()) ~meth:`GET ~headers
      "/config/tls/cert.pem"
  with
  | _, Some (`OK, _, _, _) -> true
  | _ -> false

let put_config_tls_cert_pem =
  "put tls cert pem file succeeds" @? fun () ->
  let headers = admin_headers in
  match
    request
      ~hsm_state:(operational_mock_with_mbox ())
      ~meth:`GET ~headers "/config/tls/cert.pem"
  with
  | hsm_state, Some (`OK, _, `String body, _) -> (
      let content_type = "application/x-pem-file" in
      match
        request
          ~expect:(debug "caching config to the platform")
          ~hsm_state ~meth:`PUT ~headers ~content_type ~body:(`String body)
          "/config/tls/cert.pem"
      with
      | _, Some (`Created, headers, _, _) -> (
          match Cohttp.Header.get headers "location" with
          | None -> false
          | Some loc -> String.equal loc "/api/v1/config/tls/cert.pem")
      | _ -> false)
  | _ -> false

let gen_ca () =
  let pr_key = X509.Private_key.generate `RSA in
  let sub = [ X509.Distinguished_name.Relative_distinguished_name.empty ] in
  let self_csr = X509.Signing_request.create sub pr_key |> Result.get_ok in
  let now = Ptime.of_year 2025 |> Option.get in
  let valid_until = Ptime.of_year 2030 |> Option.get in
  let extensions =
    X509.Extension.(
      empty
      |> add Basic_constraints (true, (true, None))
      |> add Key_usage (true, [ `Key_cert_sign ]))
  in
  let ca =
    X509.Signing_request.sign self_csr ~valid_from:now ~valid_until ~extensions
      pr_key sub
    |> Result.get_ok
  in
  (sub, pr_key, ca)

(* X509.Signing_request.sign does not copy the extensions requested in the
   CSR, so take them over unless others are given *)
let sign_csr ?extensions ca_key ca_sub csr =
  let extensions =
    match extensions with
    | Some e -> e
    | None ->
        X509.Signing_request.(Ext.find Extensions (info csr).extensions)
        |> Option.value ~default:X509.Extension.empty
  in
  let valid_from = Ptime.of_year 2025 |> Option.get in
  let valid_until = Ptime.of_year 2030 |> Option.get in
  X509.Signing_request.sign csr ~valid_from ~valid_until ~extensions ca_key
    ca_sub
  |> Result.get_ok

let put_config_tls_cluster_ca_pem_fail_not_signed =
  Alcotest.test_case "put tls cluster CA fails when TLS cert not signed by this"
    `Quick (fun () ->
      let _, _, ca = gen_ca () in
      let test_ca = X509.Certificate.encode_pem ca in
      let headers = admin_headers in
      let content_type = "application/x-pem-file" in
      (* try to set CA without signing tls cert first *)
      let hsm_state, err_msg =
        request ~hsm_state:(operational_mock ()) ~meth:`PUT ~headers
          ~content_type ~body:(`String test_ca) "/cluster/tls/ca.pem"
        |> returns_string' ~with_status:`Precondition_failed
      in
      Alcotest.(
        check string "error msg"
          "{\"message\":\"the installed TLS cert is not signed by this CA: no \
           trust anchor found for X.509 certificate")
        (String.sub err_msg 0 104);
      request ~hsm_state ~meth:`GET ~headers "/cluster/tls/ca.pem"
      |> returns_string ~with_status:`Not_found
      |> Alcotest.(
           check string "cert matches"
             "{\"message\":\"cluster CA is absent unless configured\"}"))

let put_config_tls_cluster_ca_pem_fail_invalid =
  Alcotest.test_case "put tls cluster CA fails when not a CA" `Quick (fun () ->
      let headers = admin_headers in
      let content_type = "application/x-pem-file" in
      request ~hsm_state:(operational_mock ()) ~meth:`PUT ~headers ~content_type
        ~body:(`String "this is not a PEM file") "/cluster/tls/ca.pem"
      |> returns_string ~with_status:`Bad_request
      |> Alcotest.(
           check string "error message" "{\"message\":\"No certificate\"}"))

let put_config_tls_cert_pem_fail =
  "post tls cert pem file fail" @? fun () ->
  let headers = admin_headers in
  let content_type = "application/x-pem-file" in
  let not_a_pem = "hello this is not pem format" in
  match
    request ~hsm_state:(operational_mock ()) ~meth:`PUT ~headers ~content_type
      ~body:(`String not_a_pem) "/config/tls/cert.pem"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let subject =
  {|{
    "countryName": "DE",
    "stateOrProvinceName": "",
    "localityName": "Berlin",
    "organizationName": "Nitrokey",
    "organizationalUnitName": "",
    "commonName": "nethsm.local",
    "emailAddress": "info@nitrokey.com"
  }|}

let common_name_only = {|{ "commonName": "nethsm.local" }|}

let subject_empty_san =
  {|{
    "countryName": "DE",
    "stateOrProvinceName": "",
    "localityName": "Berlin",
    "organizationName": "Nitrokey",
    "organizationalUnitName": "",
    "commonName": "nethsm.local",
    "emailAddress": "info@nitrokey.com",
    "subjectAltNames": []
  }|}

let subject_custom_san =
  {|{
    "countryName": "DE",
    "stateOrProvinceName": "",
    "localityName": "Berlin",
    "organizationName": "Nitrokey",
    "organizationalUnitName": "",
    "commonName": "nethsm.local",
    "emailAddress": "info@nitrokey.com",
    "subjectAltNames": ["test1.example.com", "test2.example.com", "IP:192.168.1.1"]
  }|}

let post_config_tls_csr_pem =
  "post tls csr pem file succeeds" @? fun () ->
  match admin_post_request ~body:(`String subject) "/config/tls/csr.pem" with
  | _, Some (`OK, _, `String body, _) -> (
      match X509.Signing_request.decode_pem body with
      | Ok _ -> true
      | Error _ -> false)
  | _ -> false

let post_config_tls_csr_pem2 =
  "post tls csr pem with only commonName succeeds" @? fun () ->
  match
    admin_post_request ~body:(`String common_name_only) "/config/tls/csr.pem"
  with
  | _, Some (`OK, _, `String body, _) -> (
      match X509.Signing_request.decode_pem body with
      | Ok _ -> true
      | Error _ -> false)
  | _ -> false

let bad_subject =
  {|{
    "countryName": "DE",
    "stateOrProvinceName": "",
    "localityName": "Berlin",
    "organizationName": "Nitrokey",
    "organizationalUnitName": "",
    "emailAddress": "info@nitrokey.com"
  }|}

let post_config_tls_csr_pem_fails =
  "post tls csr pem without commonName fails" @? fun () ->
  match
    admin_post_request ~body:(`String bad_subject) "/config/tls/csr.pem"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let post_config_tls_csr_pem_san =
  "post tls csr pem contains SAN extension with common name" @? fun () ->
  match admin_post_request ~body:(`String subject) "/config/tls/csr.pem" with
  | _, Some (`OK, _, `String body, _) -> (
      match X509.Signing_request.decode_pem body with
      | Ok csr -> (
          let info = X509.Signing_request.info csr in
          match X509.Signing_request.Ext.find Extensions info.extensions with
          | Some extensions -> (
              match X509.Extension.find Subject_alt_name extensions with
              | Some (_, general_names) -> (
                  match X509.General_name.find DNS general_names with
                  | Some dns_names -> List.mem "nethsm.local" dns_names
                  | None -> false)
              | None -> false)
          | None -> false)
      | Error _ -> false)
  | _ -> false

let post_config_tls_csr_pem_empty_san =
  "post tls csr pem with empty subjectAltNames has no SAN extension"
  @? fun () ->
  match
    admin_post_request ~body:(`String subject_empty_san) "/config/tls/csr.pem"
  with
  | _, Some (`OK, _, `String body, _) -> (
      match X509.Signing_request.decode_pem body with
      | Ok csr -> (
          let info = X509.Signing_request.info csr in
          match X509.Signing_request.Ext.find Extensions info.extensions with
          | Some extensions -> (
              match X509.Extension.find Subject_alt_name extensions with
              | Some _ -> false (* Should not have SAN extension *)
              | None -> true (* Correctly has no SAN extension *))
          | None -> true
          (* Correctly has no extensions at all *))
      | Error _ -> false)
  | _ -> false

let post_config_tls_csr_pem_custom_san =
  "post tls csr pem with custom subjectAltNames contains specified names"
  @? fun () ->
  match
    admin_post_request ~body:(`String subject_custom_san) "/config/tls/csr.pem"
  with
  | _, Some (`OK, _, `String body, _) -> (
      match X509.Signing_request.decode_pem body with
      | Ok csr -> (
          let info = X509.Signing_request.info csr in
          match X509.Signing_request.Ext.find Extensions info.extensions with
          | Some extensions -> (
              match X509.Extension.find Subject_alt_name extensions with
              | Some (_, general_names) ->
                  let dns_ok =
                    match X509.General_name.find DNS general_names with
                    | Some dns_names ->
                        List.mem "test1.example.com" dns_names
                        && List.mem "test2.example.com" dns_names
                        && not (List.mem "nethsm.local" dns_names)
                        (* Should NOT contain commonName *)
                    | None -> false
                  in
                  let ip_ok =
                    match X509.General_name.find IP general_names with
                    | Some [ ip_oct ] ->
                        Ipaddr.of_string_exn "192.168.1.1"
                        |> Ipaddr.to_octets = ip_oct
                    | _ -> false
                  in
                  dns_ok && ip_ok
              | None -> false)
          | None -> false)
      | Error _ -> false)
  | _ -> false

let csr_san csr_pem =
  let csr = X509.Signing_request.decode_pem csr_pem |> Result.get_ok in
  X509.Signing_request.(Ext.find Extensions (info csr).extensions)
  |> Fun.flip Option.bind (X509.Extension.find Subject_alt_name)
  |> Option.map snd

let post_cluster_tls_csr_pem_default_san =
  Alcotest.test_case
    "post cluster tls csr pem without subjectAltNames uses configured IP" `Quick
    (fun () ->
      let san =
        admin_post_request ~body:(`String subject) "/cluster/tls/csr.pem"
        |> returns_string ~with_status:`OK
        |> csr_san |> Option.get
      in
      let find k = X509.General_name.find k san |> Option.value ~default:[] in
      Alcotest.(check (list string))
        "IP SAN"
        [ Ipaddr.(to_octets (of_string_exn "192.168.1.1")) ]
        (find IP);
      Alcotest.(check (list string)) "DNS SAN" [ "nethsm.local" ] (find DNS))

let post_cluster_tls_csr_pem_invalid_san =
  Alcotest.test_case "post cluster tls csr pem rejects unusable subjectAltNames"
    `Quick (fun () ->
      List.iter
        (fun names ->
          let body =
            Fmt.str {|{ "commonName": "nethsm", "subjectAltNames": %s }|} names
          in
          admin_post_request ~body:(`String body) "/cluster/tls/csr.pem"
          |> returns_string ~with_status:`Bad_request
          |> ignore)
        [
          {|[]|};
          {|[""]|};
          {|["nethsm.local"]|};
          {|["IP:192.168.1.1", ""]|};
          {|["IP:192.168.1.1", "IP:foo"]|};
          {|["IP:127.0.0.1"]|};
          {|["IP:192.168.1.1", "IP:127.0.0.1"]|};
          {|["IP:192.168.1.1", "IP:0.0.0.0"]|};
          {|["IP:::1"]|};
          {|["IP:ff02::1"]|};
          {|["IP:255.255.255.255"]|};
        ];
      admin_post_request
        ~body:
          (`String
             {|{ "commonName": "nethsm", "subjectAltNames": ["IP:169.254.169.1", "IP:fc00:22:1::2", "node1.example.com"] }|})
        "/cluster/tls/csr.pem"
      |> returns_string ~with_status:`OK
      |> ignore)

let put_cluster_tls_cert_pem_san =
  Alcotest.test_case
    "put cluster tls cert pem needs a usable IP SAN, ignores the rest" `Quick
    (fun () ->
      let hsm_state, csr_pem =
        admin_post_request
          ~hsm_state:(operational_mock_with_mbox ())
          ~body:(`String subject) "/cluster/tls/csr.pem"
        |> returns_string' ~with_status:`OK
      in
      let csr = X509.Signing_request.decode_pem csr_pem |> Result.get_ok in
      let ca_sub, ca_key, _ca = gen_ca () in
      let put ?expect ~extensions () =
        let cert = sign_csr ~extensions ca_key ca_sub csr in
        request ?expect ~hsm_state ~meth:`PUT ~headers:admin_headers
          ~content_type:"application/x-pem-file"
          ~body:(`String (X509.Certificate.encode_pem cert))
          "/cluster/tls/cert.pem"
      in
      let rejected ~extensions =
        put ~extensions () |> returns_string ~with_status:`Bad_request
      in
      let with_san san =
        X509.Extension.(add Subject_alt_name (false, san) empty)
      in
      let ips l =
        with_san
          X509.General_name.(
            singleton IP
              (List.map Ipaddr.(fun s -> to_octets (of_string_exn s)) l))
      in
      let msg =
        {|{"message":"cluster subject alternative names must contain at least one usable IP address"}|}
      in
      Alcotest.(check string)
        "no SAN" msg
        (rejected ~extensions:X509.Extension.empty);
      Alcotest.(check string)
        "DNS only" msg
        (rejected
           ~extensions:
             (with_san X509.General_name.(singleton DNS [ "nethsm.local" ])));
      Alcotest.(check string)
        "loopback only" msg
        (rejected ~extensions:(ips [ "127.0.0.1"; "::1" ]));
      put
        ~expect:(debug "caching config to the platform")
        ~extensions:(ips [ "192.168.1.1"; "127.0.0.1" ])
        ()
      |> returns_empty ~with_status:`Created)

let setup_cluster_ca hsm_state =
  let headers = admin_headers in
  (* create a self-signed CA and get the NetHSM CSR *)
  let hsm_state, csr_pem =
    admin_post_request ~hsm_state ~body:(`String subject) "/cluster/tls/csr.pem"
    |> returns_string' ~with_status:`OK
  in
  (* sign the CSR with our CA *)
  let csr = X509.Signing_request.decode_pem csr_pem |> Result.get_ok in
  let ca_sub, ca_key, ca = gen_ca () in
  let ca_pem = X509.Certificate.encode_pem ca in
  let new_cert = sign_csr ca_key ca_sub csr in
  let content_type = "application/x-pem-file" in
  let new_cert_pem = X509.Certificate.encode_pem new_cert in
  (* replace the NetHSM with that newly signed cert *)
  let hsm_state =
    request ~hsm_state ~meth:`PUT ~headers ~content_type
      ~expect:(debug "caching config to the platform")
      ~body:(`String new_cert_pem) "/cluster/tls/cert.pem"
    |> returns_empty' ~with_status:`Created
  in
  (* now set the NetHSM CA *)
  let hsm_state =
    request ~hsm_state ~meth:`PUT ~headers ~content_type
      ~expect:(debug "caching config to the platform")
      ~body:(`String ca_pem) "/cluster/tls/ca.pem"
    |> returns_empty' ~with_status:`Created
  in
  (hsm_state, ca_pem)

let put_config_tls_cluster_ca_pem =
  Alcotest.test_case "put tls cluster CA succeeds when cert is signed by it"
    `Quick (fun () ->
      let headers = admin_headers in
      (* get the old cert, for last test *)
      let hsm_state, old_cert_pem =
        request ~headers
          ~hsm_state:(operational_mock_with_mbox ())
          "/cluster/tls/cert.pem"
        |> returns_string' ~with_status:`OK
      in
      let hsm_state, ca_pem = setup_cluster_ca hsm_state in

      (* we should now be able to query the CA, which should match *)
      let hsm_state, ca_pem' =
        request ~hsm_state ~meth:`GET ~headers "/cluster/tls/ca.pem"
        |> returns_string' ~with_status:`OK
      in
      Alcotest.(check string "cert matches" ca_pem ca_pem');
      (* Check that we cannot put the old cert again, as it's not signed by the
         CA *)
      let content_type = "application/x-pem-file" in
      let err_msg =
        request ~hsm_state ~meth:`PUT ~headers ~content_type
          ~body:(`String old_cert_pem) "/cluster/tls/cert.pem"
        |> returns_string ~with_status:`Precondition_failed
      in
      Alcotest.(
        check string "error msg"
          "{\"message\":\"the cluster CA is set, and the given cert is not \
           signed by it: no trust anchor found for X.509 certificate"
          (String.sub err_msg 0 118));
      (* Check that we cannot generate a new cert when cluster CA is set *)
      let keygen_req = {|{ "type": "RSA", "length": 2048 }|} in
      admin_post_request ~hsm_state ~body:(`String keygen_req)
        "/config/tls/generate"
      |> returns_string ~with_status:`Precondition_failed
      |> Alcotest.(
           check string "error msg"
             "{\"message\":\"cannot generate cert if cluster CA has been set\"}"))

let system_backup_and_restore_operational ~unattended ~changed_devkey
    ~changed_devid ~cluster_ca_before =
  let backup_passphrase = "backup passphrase" in
  let passphrase =
    Printf.sprintf "{ \"newPassphrase\" : %S, \"currentPassphrase\":\"\" }"
      backup_passphrase
  in
  let hsm_state =
    hsm_with_key ~mbox:happy_mbox ~and_namespace:"namespace1" ()
  in
  let* hsm_state =
    admin_put_request ~hsm_state ~body:(`String passphrase)
      "/config/backup-passphrase"
    |> Expect.no_content
  in
  let hsm_state =
    if cluster_ca_before then
      (* create a Cluster CA, it should get restored if deleted *)
      let hsm_state, _ = setup_cluster_ca hsm_state in
      hsm_state
    else hsm_state
  in
  let headers = auth_header "backup" "backupUserPassphrase" in
  let* _hsm_state, s =
    request ~meth:`POST ~hsm_state ~headers "/system/backup" |> Expect.stream
  in
  let backup_data = String.concat "" (Lwt_main.run (Lwt_stream.to_list s)) in
  let expect_ns = info "removed (namespace1)" ^ info "removed (subKeyID)" in
  let post_backup_operations hsm_state =
    let ( let* ) = Option.bind in

    let* hsm_state =
      if unattended then
        admin_put_request ~body:(`String {|{"status":"on"}|}) ~hsm_state
          "/config/unattended-boot"
        |> Expect.no_content
      else Some hsm_state
    in
    (* backup is done, let's remove a key and try to restore it *)
    let* hsm_state =
      let expect = info "removed (keyID)" in
      request ~expect ~meth:`DELETE ~hsm_state ~headers:admin_headers
        "/keys/keyID"
      |> Expect.no_content
    in
    (* add key, we'll check that it's removed after restore *)
    Lwt_main.run
      (let mechanisms = Keyfender.Json.(MS.singleton RSA_Decryption_PKCS1) in
       Hsm.Key.add_pem hsm_state mechanisms ~namespace:None ~id:"newKeyID"
         test_key_pem no_restrictions no_label)
    |> Result.get_ok;
    (* do the same with namespaces *)
    let* hsm_state =
      request ~expect:expect_ns ~meth:`DELETE ~hsm_state ~headers:admin_headers
        "/namespaces/namespace1"
      |> Expect.no_content
    in
    let expect = info "created (namespace3)" in
    let* hsm_state =
      request ~expect ~meth:`PUT ~hsm_state ~headers:admin_headers
        "/namespaces/namespace3"
      |> Expect.no_content
    in
    (* the unlock passphrase is changed, must be restored *)
    Lwt_main.run
      (Hsm.Config.change_unlock_passphrase hsm_state
         ~new_passphrase:"i am secure" ~current_passphrase:"unlockPassphrase")
    |> Result.get_ok;
    (* the removed key is indeed removed *)
    let* _ =
      request ~headers:admin_headers ~hsm_state "/keys/keyID"
      |> Expect.not_found
    in
    if cluster_ca_before then Some hsm_state
    else
      (* create a Cluster CA, it should get removed afterwards *)
      let hsm_state, _ = setup_cluster_ca hsm_state in
      Some hsm_state
  in
  let* hsm_state = post_backup_operations hsm_state in
  (* restore *)
  let* hsm_state =
    if changed_devid || changed_devkey then
      let platform =
        {
          platform with
          deviceKey = "//////////////////////////////////////////8=";
        }
      in
      let platform =
        if changed_devid then { platform with deviceId = "0000000001" }
        else platform
      in
      let hsm_state =
        hsm_with_key ~platform ~mbox:happy_mbox ~and_namespace:"namespace1" ()
      in
      admin_put_request ~hsm_state ~body:(`String passphrase)
        "/config/backup-passphrase"
      |> returns_empty' ~with_status:`No_content
      |> post_backup_operations
    else Some hsm_state
  in
  let changed_log =
    if changed_devid then
      info
        "different device: importing + re-encrypting local configs from device \
         0000000000"
      ^ info
          "different device: removing all /local/0000000000/config keys before \
           writing in /local/0000000001/config"
      ^ debug "restoring /local/0000000001/config/unlock-salt"
    else if changed_devkey then
      info "device has been reset: re-encrypting local configs"
      ^ debug "restoring /local/0000000000/config/unlock-salt"
    else info "no config re-encrypt needed"
  in
  let unattended_log =
    if unattended then
      info "Disabling unattended boot since domain key might have changed"
    else ""
  in
  let* hsm_state =
    let expect =
      multipart_log ^ info "Domain Key changed."
      ^ info "Rewriting stored Domain Key."
      ^ unattended_log
      ^ debug "removing: /key/newKeyID\n"
      ^ debug "removing: /namespace/namespace3\n"
      ^ (if cluster_ca_before then ""
         else debug "removing: /config/cluster-ca\n")
      ^ changed_log
      ^ debug "caching config to the platform"
    in
    let arguments =
      Yojson.Safe.to_string
        (Keyfender.Json.restore_req_to_yojson
           ({
              backupPassphrase = Some backup_passphrase;
              systemTime = Some (Ptime.to_rfc3339 Ptime.epoch);
            }
             : Keyfender.Json.restore_req))
    in
    let content_type, body =
      create_multipart_request
        [ ("arguments", arguments); ("backup_data", backup_data) ]
    in
    request ~expect ~meth:`POST ~hsm_state ~headers:admin_headers ~content_type
      ~body:(`String body) "/system/restore"
    |> Expect.no_content
  in
  (* after first restore it should be locked *)
  assert (Hsm.state hsm_state = `Locked);
  let unlock_json = {|{ "passphrase": "unlockPassphrase" }|} in
  (* the restore brought back the unlock salt from before the passphrase
     change, so the failed-unlock digest is renewed *)
  let expect = debug "caching config to the platform" in
  let* hsm_state =
    request ~meth:`POST ~body:(`String unlock_json) ~hsm_state ~expect "/unlock"
    |> Expect.no_content
  in
  assert (Hsm.state hsm_state = `Operational);
  (* check that deleted keys are restored *)
  let* _ =
    request ~headers:admin_headers ~hsm_state "/keys/keyID" |> Expect.ok
  in
  (* check that new keys are deleted *)
  let* _ =
    request ~headers:admin_headers ~hsm_state "/keys/newKeyID"
    |> Expect.not_found
  in
  (* same for namespaces and related keys *)
  let* _ =
    request ~expect:expect_ns ~headers:admin_headers ~meth:`DELETE ~hsm_state
      "/namespaces/namespace1"
    |> Expect.no_content
  in
  let* _ =
    request ~headers:admin_headers ~meth:`DELETE ~hsm_state
      "/namespaces/namespace3"
    |> Expect.not_found
  in
  (* check that cluster CA deleted or still present, depending when it was set *)
  request ~headers:admin_headers ~meth:`GET ~hsm_state "/cluster/tls/ca.pem"
  |> returns_string ~with_status:(if cluster_ca_before then `OK else `Not_found)
  |> ignore;

  (* second restore *)
  let* hsm_state =
    let expect =
      multipart_log ^ changed_log ^ debug "caching config to the platform"
    in
    let arguments =
      Yojson.Safe.to_string
        (Keyfender.Json.restore_req_to_yojson
           ({
              backupPassphrase = Some backup_passphrase;
              systemTime = Some (Ptime.to_rfc3339 Ptime.epoch);
            }
             : Keyfender.Json.restore_req))
    in
    let content_type, body =
      create_multipart_request
        [ ("arguments", arguments); ("backup_data", backup_data) ]
    in
    request ~expect ~meth:`POST ~hsm_state ~headers:admin_headers ~content_type
      ~body:(`String body) "/system/restore"
    |> Expect.no_content
  in
  (* after second restore it should be operational *)
  assert (Hsm.state hsm_state = `Operational);
  (* same backup passphrase should continue to work *)
  let headers = auth_header "backup" "backupUserPassphrase" in
  request ~meth:`POST ~hsm_state ~headers "/system/backup"
  |> returns_stream ~with_status:`OK
  |> ignore

let system_backup_and_restore_operational_changed_devkey_unattended =
  Alcotest.test_case
    "a request for /system/restore succeeds while operational on a reset \
     device. Unattended boot"
    `Quick (fun () ->
      system_backup_and_restore_operational ~changed_devkey:true
        ~changed_devid:false ~unattended:true ~cluster_ca_before:false)

let system_backup_and_restore_operational_changed_all_unattended =
  Alcotest.test_case
    "a request for /system/restore succeeds while operational on a different  \
     device. Unattended boot"
    `Quick (fun () ->
      system_backup_and_restore_operational ~changed_devkey:true
        ~changed_devid:true ~unattended:true ~cluster_ca_before:false)

let system_backup_and_restore_operational_unattended =
  Alcotest.test_case
    "a request for /system/restore succeeds while operational. Unattended boot"
    `Quick (fun () ->
      system_backup_and_restore_operational ~changed_devkey:false
        ~changed_devid:false ~unattended:true ~cluster_ca_before:false)

let system_backup_and_restore_operational_changed_devkey =
  Alcotest.test_case
    "a request for /system/restore succeeds while operational on a reset device"
    `Quick (fun () ->
      system_backup_and_restore_operational ~changed_devkey:true
        ~changed_devid:false ~unattended:false ~cluster_ca_before:false)

let system_backup_and_restore_operational_changed_all =
  Alcotest.test_case
    "a request for /system/restore succeeds while operational on a different \
     device"
    `Quick (fun () ->
      system_backup_and_restore_operational ~changed_devkey:true
        ~changed_devid:true ~unattended:false ~cluster_ca_before:false)

let system_backup_and_restore_operational_changed_devkey_ca_before =
  Alcotest.test_case
    "a request for /system/restore succeeds while operational on a reset \
     device, with cluster CA preconfigured"
    `Quick (fun () ->
      system_backup_and_restore_operational ~changed_devkey:true
        ~changed_devid:false ~unattended:false ~cluster_ca_before:true)

let system_backup_and_restore_operational_ca_before =
  Alcotest.test_case
    "a request for /system/restore succeeds while operational with cluster CA \
     preconfigured"
    `Quick (fun () ->
      system_backup_and_restore_operational ~changed_devkey:false
        ~changed_devid:false ~unattended:false ~cluster_ca_before:true)

let system_backup_and_restore_operational =
  Alcotest.test_case "a request for /system/restore succeeds while operational"
    `Quick (fun () ->
      system_backup_and_restore_operational ~changed_devkey:false
        ~changed_devid:false ~unattended:false ~cluster_ca_before:false)

let post_config_tls_generate =
  let generate_json = {|{ type: "RSA", length: 2048 }|} in
  let decode_key pem_data =
    match X509.Public_key.decode_pem pem_data with
    | Ok v -> v
    | Error _ -> raise (Failure "decode_key")
  in
  let get_public_key ~hsm_state =
    match
      request ~hsm_state ~meth:`GET ~headers:admin_headers
        "/config/tls/public.pem"
    with
    | _, Some (`OK, _, `String body, _) -> decode_key body
    | _ -> raise (Failure "get_public_key")
  in
  "post tls generate" @? fun () ->
  let hsm_state = operational_mock_with_mbox () in
  try
    (* obtain generated key at provision *)
    let initial_key = get_public_key ~hsm_state in
    (* call the generate endpoint to generate an RSA key *)
    match
      admin_post_request ~hsm_state ~body:(`String generate_json)
        ~expect:(debug "caching config to the platform")
        "/config/tls/generate"
    with
    | _, Some (`No_content, _, _, _) ->
        (* check that the tls key is different from the initial key *)
        let new_key = get_public_key ~hsm_state in
        not
          (String.equal
             (X509.Public_key.fingerprint new_key)
             (X509.Public_key.fingerprint initial_key))
    | _ -> false
  with Failure _ -> false

let post_cluster_tls_generate_caches_cluster_fields =
  Alcotest.test_case
    "post cluster tls generate caches the new key in the cluster fields" `Quick
    (fun () ->
      let pushed = ref [] in
      let f = function
        | Hsm.Set_local_config c ->
            pushed := c :: !pushed;
            Hsm.EmptyResult
        | _ -> Hsm.EmptyResult
      in
      let hsm_state = operational_mock_with_mbox' f in
      pushed := [];
      admin_post_request ~hsm_state
        ~body:(`String {|{ type: "RSA", length: 2048 }|})
        ~expect:(debug "caching config to the platform")
        "/cluster/tls/generate"
      |> returns_empty ~with_status:`No_content;
      let cluster_public =
        request ~hsm_state ~headers:admin_headers "/cluster/tls/public.pem"
        |> returns_string ~with_status:`OK
      in
      match !pushed with
      | [ c ] ->
          Alcotest.(check (option string)) "API cert" None c.tls_cert;
          Alcotest.(check (option string)) "API key" None c.tls_key;
          let pushed_public =
            Option.get c.tls_cluster_key
            |> X509.Private_key.decode_pem |> Result.get_ok
            |> X509.Private_key.public |> X509.Public_key.encode_pem
          in
          Alcotest.(check string) "cluster key" cluster_public pushed_public;
          Alcotest.(check bool)
            "cluster cert" true
            (Option.is_some c.tls_cluster_cert)
      | l ->
          Alcotest.failf "expected one local config push, got %d"
            (List.length l))

let post_config_tls_generate_generic_key =
  "post tls generate fail generic key" @? fun () ->
  let hsm_state = operational_mock () in
  try
    match
      admin_post_request ~hsm_state
        ~body:(`String {|{ type: "Generic", length: 2048 }|})
        "/config/tls/generate"
    with
    | _, Some (`Bad_request, _, _, _) -> true
    | _ -> false
  with Failure _ -> false

let post_config_tls_generate_bad_length =
  "post tls generate fail bad length" @? fun () ->
  let hsm_state = operational_mock () in
  try
    match
      admin_post_request ~hsm_state
        ~body:(`String {|{ type: "RSA", length: 100 }|}) "/config/tls/generate"
    with
    | _, Some (`Bad_request, _, _, _) -> true
    | _ -> false
  with Failure _ -> false

let config_network_ok =
  Alcotest.test_case "GET on /config/network succeeds" `Quick (fun () ->
      let expect =
        warning
          "error Cannot find the key /local/0000000000/config/ip-config while \
           retrieving IP, using and storing default"
      in
      let body =
        request ~expect
          ~hsm_state:(operational_mock_with_mbox ())
          ~meth:`GET ~headers:admin_headers "/config/network"
        |> returns_string ~with_status:`OK
      in
      Alcotest.(check string)
        "body"
        "{\"ipAddress\":\"192.168.1.1\",\"netmask\":\"255.255.255.0\",\"gateway\":\"0.0.0.0\"}"
        body)

let config_network_set_ok =
  Alcotest.test_case "PUT on /config/network succeeds" `Quick (fun () ->
      let new_network =
        {|{"ipAddress":"6.6.6.6","netmask":"255.255.255.0","gateway":"0.0.0.0","ipv6":null}|}
      in
      let old_network =
        {|{"ipAddress":"6.6.6.6","netmask":"255.255.255.0","gateway":"0.0.0.0"}|}
      in

      let print_set_local = function
        | Hsm.Set_local_config local_conf ->
            Logs.info (fun f ->
                f "sent to platform: %s"
                  (Keyfender.Json.network_config_to_string
                     local_conf.network_config
                  |> Yojson.Safe.to_string));
            Hsm.EmptyResult
        | _ -> EmptyResult
      in
      let hsm_state = operational_mock_with_mbox' print_set_local in
      let hsm_state' =
        admin_put_request
          ~expect:
            (debug "caching config to the platform"
            ^ info
                "sent to platform: \
                 \"{\\\"ipv4\\\":{\\\"cidr\\\":\\\"6.6.6.6/24\\\",\\\"gateway\\\":null}}\""
            )
          ~hsm_state ~body:(`String new_network) "/config/network"
        |> returns_empty' ~with_status:`No_content
      in
      let body =
        request ~hsm_state:hsm_state' ~meth:`GET ~headers:admin_headers
          "/config/network"
        |> returns_string ~with_status:`OK
      in
      Alcotest.(check string) "returns the same config" old_network body;
      (* still accept old config format *)
      let hsm_state' =
        admin_put_request
          ~expect:
            (debug "caching config to the platform"
            ^ info
                "sent to platform: \
                 \"{\\\"ipv4\\\":{\\\"cidr\\\":\\\"6.6.6.6/24\\\",\\\"gateway\\\":null}}\""
            )
          ~hsm_state ~body:(`String old_network) "/config/network"
        |> returns_empty' ~with_status:`No_content
      in
      let body =
        request ~hsm_state:hsm_state' ~meth:`GET ~headers:admin_headers
          "/config/network"
        |> returns_string ~with_status:`OK
      in
      Alcotest.(check string) "returns the same config" old_network body)

let config_network_set_ipv6_ok =
  Alcotest.test_case "PUT on /config/network succeeds with ipv6" `Quick
    (fun () ->
      let print_set_local = function
        | Hsm.Set_local_config local_conf ->
            Logs.info (fun f ->
                f "sent to platform: %s"
                  (Keyfender.Json.network_config_to_string
                     local_conf.network_config
                  |> Yojson.Safe.to_string));
            Hsm.EmptyResult
        | _ -> Hsm.EmptyResult
      in
      let new_network =
        {|{"ipAddress":"6.6.6.6","netmask":"255.255.255.0","gateway":"0.0.0.0","ipv6":{"cidr":"::1/8","gateway":"::1"}}|}
      in
      let hsm_state = operational_mock_with_mbox' print_set_local in
      let expect =
        debug "caching config to the platform"
        ^ info
            "sent to platform: \
             \"{\\\"ipv4\\\":{\\\"cidr\\\":\\\"6.6.6.6/24\\\",\\\"gateway\\\":null},\\\"ipv6\\\":{\\\"cidr\\\":\\\"::1/8\\\",\\\"gateway\\\":\\\"::1\\\"}}\""
      in

      let hsm_state =
        admin_put_request ~expect ~hsm_state ~body:(`String new_network)
          "/config/network"
        |> returns_empty' ~with_status:`No_content
      in
      let body =
        request ~hsm_state ~meth:`GET ~headers:admin_headers "/config/network"
        |> returns_string ~with_status:`OK
      in
      Alcotest.(check string) "returns the same config" new_network body)

let config_network_set_fail =
  Alcotest.test_case "PUT with invalid IP address on /config/network fails"
    `Quick (fun () ->
      let new_network =
        {|{"ipAddress":"6.6.6.666","netmask":"255.255.255.0","gateway":"0.0.0.0"}|}
      in
      let body =
        admin_put_request ~body:(`String new_network) "/config/network"
        |> returns_string ~with_status:`Bad_request
      in
      Alcotest.(check string)
        "error message"
        "{\"message\":\"Invalid data for JSON schema: Ipaddr: fourth octet out \
         of bounds.\"}"
        body)

let config_logging_ok =
  Alcotest.test_case "GET on /config/logging succeeds" `Quick (fun () ->
      let body =
        request ~hsm_state:(operational_mock ()) ~meth:`GET
          ~headers:admin_headers "/config/logging"
        |> returns_string ~with_status:`OK
      in
      Alcotest.(check string)
        "default config"
        "{\"ipAddress\":\"0.0.0.0\",\"port\":514,\"logLevel\":\"info\"}" body)

let config_logging_set_ok =
  "PUT on /config/logging succeeds" @? fun () ->
  let new_logging = {|{"ipAddress":"6.6.6.6","port":514,"logLevel":"error"}|} in
  let hsm_state = operational_mock_with_mbox () in
  match
    admin_put_request ~hsm_state ~body:(`String new_logging) "/config/logging"
  with
  | hsm_state, Some (`No_content, _, _, _) -> (
      match
        request ~hsm_state ~meth:`GET ~headers:admin_headers "/config/logging"
      with
      | _, Some (`OK, _, `String body, _) -> String.equal body new_logging
      | _ -> false)
  | _ -> false

let config_logging_set_fail =
  "PUT with invalid logLevel on /config/logging fails" @? fun () ->
  let new_logging =
    {|{"ipAddress":"6.6.6.6","port":514,"logLevel":"nonexisting"}|}
  in
  match admin_put_request ~body:(`String new_logging) "/config/logging" with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let config_time_ok =
  "GET on /config/time succeeds" @? fun () ->
  match
    request ~hsm_state:(operational_mock ()) ~headers:admin_headers
      "/config/time"
  with
  | _, Some (`OK, _, `String body, _) -> (
      match Yojson.Safe.from_string body with
      | `Assoc [ ("time", `String time) ] -> (
          match Ptime.of_rfc3339 time with Ok _ -> true | _ -> false)
      | _ -> false)
  | _ -> false

let config_time_set_ok =
  "PUT on /config/time succeeds" @? fun () ->
  let new_time = {|{time: "1970-01-01T00:00:00-00:00"}|} in
  match
    admin_put_request
      ~hsm_state:(operational_mock_with_mbox ())
      ~expect:(debug "caching config to the platform")
      ~body:(`String new_time) "/config/time"
  with
  | hsm_state, Some (`No_content, _, _, _) -> (
      match request ~hsm_state ~headers:admin_headers "/config/time" with
      | _, Some (`OK, _, `String body, _) -> (
          match Yojson.Safe.from_string body with
          | `Assoc [ ("time", `String time) ] -> (
              match Ptime.of_rfc3339 time with Ok _ -> true | _ -> false)
          | _ -> false)
      | _ -> false)
  | _ -> false

let config_time_set_fail =
  "PUT with invalid timestamp on /config/time fails" @? fun () ->
  let new_time = {|{time: "1234"}|} in
  match admin_put_request ~body:(`String new_time) "/config/time" with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let config_ntp_ok =
  Alcotest.test_case "GET on /config/ntp succeeds" `Quick (fun () ->
      let body =
        request ~hsm_state:(operational_mock ()) ~meth:`GET
          ~headers:admin_headers "/config/ntp"
        |> returns_string ~with_status:`OK
      in
      Alcotest.(check string) "default ntp config" "{}" body)

let config_ntp_set_ok =
  Alcotest.test_case "PUT on /config/ntp succeeds" `Quick (fun () ->
      let new_ntp = {|{"ntpIP":"192.168.1.1","ntsName":"nts.example.com"}|} in
      let hsm_state =
        admin_put_request
          ~hsm_state:(operational_mock_with_mbox ())
          ~expect:(debug "caching config to the platform")
          ~body:(`String new_ntp) "/config/ntp"
        |> returns_empty' ~with_status:`No_content
      in
      let body =
        request ~hsm_state ~meth:`GET ~headers:admin_headers "/config/ntp"
        |> returns_string ~with_status:`OK
      in
      Alcotest.(check string) "returned ntp config" new_ntp body)

let config_ntp_set_fail =
  Alcotest.test_case "PUT with invalid body on /config/ntp fails" `Quick
    (fun () ->
      admin_put_request ~body:(`String {|{"ntpIP":12345}|}) "/config/ntp"
      |> returns_string ~with_status:`Bad_request
      |> ignore)

let change_backup_passphrase =
  "set backup passphrase succeeds" @? fun () ->
  let passphrase =
    {|{ "newPassphrase" : "my backup passphrase", "currentPassphrase" : "" }|}
  in
  match
    admin_put_request ~body:(`String passphrase) "/config/backup-passphrase"
  with
  | _, Some (`No_content, _, _, _) -> true
  | _ -> false

let change_backup_passphrase_empty =
  "change to empty backup passphrase fails" @? fun () ->
  let passphrase = {|{ "newPassphrase" : "", "currentPassphrase" : ""}|} in
  match
    admin_put_request ~body:(`String passphrase) "/config/backup-passphrase"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let invalid_config_version =
  Alcotest.test_case "invalid config/version field" `Quick @@ fun () ->
  let boot version =
    Lwt_main.run
      ( Kv_mem.connect () >>= fun data ->
        Kv_mem.set data (Mirage_kv.Key.v "config/version") version >>= fun _ ->
        Hsm.boot ~platform software_update_key data >|= fun (y, _, _) -> y )
  in
  check_failed (boot "abcdef");
  check_failed (boot "")

let namespaces_get =
  "GET on /namespaces/ succeeds" @? fun () ->
  match
    request ~hsm_state:(operational_mock ()) ~headers:admin_headers
      "/namespaces"
  with
  | _, Some (`OK, _, `String data, _) ->
      let expected = {|[{"id":"namespace1"},{"id":"namespace2"}]|} in
      String.equal expected data
  | _ -> false

let namespaces_get_nuser =
  "GET on /namespaces/ fails when called by N-Admins" @? fun () ->
  match
    request ~hsm_state:(operational_mock ()) ~headers:subadmin_headers
      "/namespaces"
  with
  | _, Some (`Forbidden, _, _, _) -> true
  | _ -> false

let namespaces_seq =
  "GET on /namespaces/ succeeds after creating and deleting a namespace"
  @? fun () ->
  let hsm_state = operational_mock () in
  let hsm_state, _ =
    request
      ~expect:(info "created (namespace3)")
      ~meth:`PUT ~hsm_state ~headers:admin_headers "/namespaces/namespace3"
  in
  let hsm_state, _ =
    request
      ~expect:(info "removed (namespace3)")
      ~meth:`DELETE ~hsm_state ~headers:admin_headers "/namespaces/namespace3"
  in
  match request ~hsm_state ~headers:admin_headers "/namespaces" with
  | _, Some (`OK, _, `String data, _) ->
      let expected = {|[{"id":"namespace1"},{"id":"namespace2"}]|} in
      String.equal expected data
  | _ -> false

let namespaces_existing_create =
  "PUT on /namespaces/namespace1 fails (already exists)" @? fun () ->
  match
    request ~meth:`PUT ~hsm_state:(operational_mock ()) ~headers:admin_headers
      "/namespaces/namespace1"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let namespaces_existing_delete =
  "DELETE on /namespaces/namespace1 succeeds with no keys" @? fun () ->
  let expect = info "removed (namespace1)" in
  match
    request ~meth:`DELETE ~expect ~hsm_state:(operational_mock ())
      ~headers:admin_headers "/namespaces/namespace1"
  with
  | _, Some (`No_content, _, _, _) -> true
  | _ -> false

let namespaces_existing_delete_keys =
  "DELETE on /namespaces/namespace1 succeeds and deletes keys" @? fun () ->
  let expect = info "removed (namespace1)" ^ info "removed (subKeyID)" in
  match
    request ~meth:`DELETE ~expect
      ~hsm_state:(hsm_with_key ~and_namespace:"namespace1" ())
      ~headers:admin_headers "/namespaces/namespace1"
  with
  | _, Some (`No_content, _, _, _) -> true
  | _ -> false

let namespaces_new_delete =
  "DELETE on /namespaces/namespace3 fails (does not exist)" @? fun () ->
  match
    request ~meth:`DELETE ~hsm_state:(operational_mock ())
      ~headers:admin_headers "/namespaces/namespace3"
  with
  | _, Some (`Not_found, _, _, _) -> true
  | _ -> false

let namespaces_new_create =
  "PUT on /namespaces/namespace3 succeeds" @? fun () ->
  let expect = info "created (namespace3)" in
  match
    request ~expect ~meth:`PUT ~hsm_state:(operational_mock ())
      ~headers:admin_headers "/namespaces/namespace3"
  with
  | _, Some (`No_content, _, _, _) -> true
  | _ -> false

let namespaces_shared_prefix =
  "Deleting a namespace does not delete namespaces that share suffix"
  @? fun () ->
  let expect = info "created (namespace11)" in
  let hsm_state =
    match
      request ~expect ~meth:`PUT
        ~hsm_state:(hsm_with_key ~and_namespace:"namespace1" ())
        ~headers:admin_headers "/namespaces/namespace11"
    with
    | hsm_state, Some (`No_content, _, _, _) -> hsm_state
    | _ -> Alcotest.fail "couldn't create namespace11"
  in
  let expect = info "removed (namespace1)" ^ info "removed (subKeyID)" in
  let hsm_state =
    match
      request ~meth:`DELETE ~expect ~hsm_state ~headers:admin_headers
        "/namespaces/namespace1"
    with
    | _, Some (`No_content, _, _, _) -> hsm_state
    | _ -> Alcotest.fail "couldn't delete namespace1"
  in
  match request ~hsm_state ~headers:admin_headers "/namespaces" with
  | _, Some (`OK, _, `String data, _) ->
      let expected = {|[{"id":"namespace11"},{"id":"namespace2"}]|} in
      Alcotest.(check string "namespace list" expected data);
      true
  | _ -> false

let users_get =
  "GET on /users/ succeeds" @? fun () ->
  match
    request ~hsm_state:(operational_mock ()) ~headers:admin_headers "/users"
  with
  | _, Some (`OK, _, `String data, _) ->
      let expected =
        {|[{"user":"admin"},{"user":"backup"},{"user":"namespace1~subadmin"},{"user":"namespace1~suboperator"},{"user":"namespace2~suboperator2"},{"user":"operator"},{"user":"operator2"}]|}
      in
      Alcotest.(check string "user list same" expected data);
      true
  | _ -> false

let users_get_namespace =
  "GET on /users/ succeeds partially when namespaced" @? fun () ->
  match
    request ~hsm_state:(operational_mock ()) ~headers:subadmin_headers "/users"
  with
  | _, Some (`OK, _, `String data, _) ->
      let expected =
        {|[{"user":"namespace1~subadmin"},{"user":"namespace1~suboperator"}]|}
      in
      Alcotest.(check string "user list same" expected data);
      true
  | _ -> false

let operator_json =
  {| { realName: "Jane User", role: "Operator", passphrase: "Very secret" } |}

let users_post =
  "POST on /users/ succeeds" @? fun () ->
  let expect = info "added Jane User (xxxx): R-Operator" in
  match admin_post_request ~expect ~body:(`String operator_json) "/users" with
  | _, Some (`Created, headers, body, _) -> (
      match Cohttp.Header.get headers "location" with
      | None -> false
      | Some loc ->
          let header_check =
            List.length (Astring.String.cuts ~empty:false ~sep:"/" loc) = 4
          in
          header_check && check_body_id body (extract_location_id loc))
  | _ -> false

let users_post_namespace =
  "POST on /users/ as N-Admin succeeds" @? fun () ->
  let expect = info "added Jane User (xxxx): R-Operator" in
  match
    request ~hsm_state:(operational_mock ()) ~meth:`POST
      ~headers:subadmin_headers ~expect ~body:(`String operator_json) "/users"
  with
  | _, Some (`Created, headers, body, _) -> (
      match Cohttp.Header.get headers "location" with
      | None -> false
      | Some loc ->
          let header_check =
            List.length (Astring.String.cuts ~empty:false ~sep:"/" loc) = 4
          in
          header_check && check_body_id body (extract_location_id loc))
  | _ -> false

let user_operator_add_root_root =
  "PUT on /users/op succeeds" @? fun () ->
  let expect = info "added Jane User (op): R-Operator" in
  match admin_put_request ~expect ~body:(`String operator_json) "/users/op" with
  | _, Some (`Created, headers, _, _) -> (
      match Cohttp.Header.get headers "location" with
      | None -> false
      | Some loc -> String.equal loc "/api/v1/users/op")
  | _ -> false

let user_operator_add_root_ns =
  "PUT on /users/namespace3~op from R-Admin succeeds with non-existing \
   namespace"
  @? fun () ->
  let expect = info "added Jane User (namespace3~op): R-Operator" in
  match
    admin_put_request ~expect ~body:(`String operator_json)
      "/users/namespace3~op"
  with
  | _, Some (`Created, headers, _, _) -> (
      match Cohttp.Header.get headers "location" with
      | None -> false
      | Some loc -> String.equal loc "/api/v1/users/namespace3~op")
  | _ -> false

let user_operator_add_ns_root =
  "PUT on /users/op fails from N-Admin" @? fun () ->
  match
    request ~meth:`PUT ~hsm_state:(operational_mock ())
      ~headers:subadmin_headers ~body:(`String operator_json) "/users/op"
  with
  | _, Some (`Forbidden, _, _, _) -> true
  | _ -> false

let user_operator_add_ns_ns =
  "PUT on /users/namespace1~op from N-Admin succeeds" @? fun () ->
  let expect = info "added Jane User (namespace1~op): R-Operator" in
  match
    request ~meth:`PUT ~hsm_state:(operational_mock ()) ~expect
      ~headers:subadmin_headers ~body:(`String operator_json)
      "/users/namespace1~op"
  with
  | _, Some (`Created, headers, _, _) -> (
      match Cohttp.Header.get headers "location" with
      | None -> false
      | Some loc -> String.equal loc "/api/v1/users/namespace1~op")
  | _ -> false

let user_operator_add_ns_ns_mismatch =
  "PUT on /users/namespace2~op fails from N-Admin from different namespace"
  @? fun () ->
  match
    request ~meth:`PUT ~hsm_state:(operational_mock ())
      ~headers:subadmin_headers ~body:(`String operator_json)
      "/users/namespace2~op"
  with
  | _, Some (`Forbidden, _, _, _) -> true
  | _ -> false

let user_operator_add_root_ns_existing =
  "PUT on /users/namespace1~op with namespace fails when namespace exists"
  @? fun () ->
  match
    request ~meth:`PUT ~hsm_state:(operational_mock ()) ~headers:admin_headers
      ~body:(`String operator_json) "/users/namespace1~op"
  with
  | _, Some (`Forbidden, _, _, _) -> true
  | _ -> false

let users_post_root_invalid1 =
  "POST on /users/~ as R-Admin fails" @? fun () ->
  match
    request ~hsm_state:(operational_mock ()) ~meth:`POST ~headers:admin_headers
      ~body:(`String operator_json) "/users/~"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let users_post_root_invalid2 =
  "POST on /users/~name as R-Admin fails" @? fun () ->
  match
    request ~hsm_state:(operational_mock ()) ~meth:`POST ~headers:admin_headers
      ~body:(`String operator_json) "/users/~name"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let users_post_root_invalid3 =
  "POST on /users/namespace1 as R-Admin fails" @? fun () ->
  match
    request ~hsm_state:(operational_mock ()) ~meth:`POST ~headers:admin_headers
      ~body:(`String operator_json) "/users/namespace1"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let users_post_ns_root =
  "POST on /users/ as R-Admin fails" @? fun () ->
  let expect = info "added Jane User (xxxx): R-Operator" in
  match
    request ~hsm_state:(operational_mock ()) ~meth:`POST
      ~headers:subadmin_headers ~expect ~body:(`String operator_json) "/users/"
  with
  | _, Some (`Created, _, _, _) -> true
  | _ -> false

let users_post_ns_ns =
  "POST on /users/namespace1~ as N-Admin succeeds" @? fun () ->
  let expect = info "added Jane User (xxxx): R-Operator" in
  match
    request ~hsm_state:(operational_mock ()) ~meth:`POST ~expect
      ~headers:subadmin_headers ~body:(`String operator_json)
      "/users/namespace1~"
  with
  | _, Some (`Created, headers, body, _) -> (
      match Cohttp.Header.get headers "location" with
      | None -> Alcotest.fail "no location headers"
      | Some loc ->
          Alcotest.(
            check int
              ("header segments: " ^ loc)
              4
              (List.length @@ Astring.String.cuts ~empty:false ~sep:"/" loc));
          check_body_id body (extract_location_id loc))
  | _ -> false

let users_post_ns_ns_mismatch =
  "POST on /users/namespace2~ as N-Admin from namespace1 fails" @? fun () ->
  match
    request ~hsm_state:(operational_mock ()) ~meth:`POST
      ~headers:subadmin_headers ~body:(`String operator_json)
      "/users/namespace2~"
  with
  | _, Some (`Forbidden, _, _, _) -> true
  | _ -> false

let user_operator_add_empty_passphrase =
  let operator_json =
    {| { realName: "Jane User", role: "Operator", passphrase: "" } |}
  in
  "PUT on /users/op fails (empty passphrase)" @? fun () ->
  match admin_put_request ~body:(`String operator_json) "/users/op" with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let user_operator_add_invalid_id =
  "PUT on /users// fails (invalid id)" @? fun () ->
  match admin_put_request ~body:(`String operator_json) "/users//" with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let user_operator_add_invalid_id2 =
  "PUT on /users/<long id>/ fails (ID too long)" @? fun () ->
  let id =
    "1234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890"
  in
  match
    admin_put_request ~body:(`String operator_json) ("/users/" ^ id ^ "/")
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let user_operator_add_invalid_id3 =
  "PUT on /users/test+user/ fails (invalid char)" @? fun () ->
  let id = "test+user" in
  match
    admin_put_request ~body:(`String operator_json) ("/users/" ^ id ^ "/")
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let user_operator_add_valid_id_with_dash =
  "PUT on /users/test-user succeeds (dash allowed)" @? fun () ->
  let id = "test-user" in
  let expect = info ("added Jane User (" ^ id ^ "): R-Operator") in
  match
    admin_put_request ~expect ~body:(`String operator_json) ("/users/" ^ id)
  with
  | _, Some (`Created, headers, _, _) -> (
      match Cohttp.Header.get headers "location" with
      | None -> false
      | Some loc -> String.equal loc ("/api/v1/users/" ^ id))
  | _ -> false

let user_operator_add_valid_id_with_underscore =
  "PUT on /users/test_user succeeds (underscore allowed)" @? fun () ->
  let id = "test_user" in
  let expect = info ("added Jane User (" ^ id ^ "): R-Operator") in
  match
    admin_put_request ~expect ~body:(`String operator_json) ("/users/" ^ id)
  with
  | _, Some (`Created, headers, _, _) -> (
      match Cohttp.Header.get headers "location" with
      | None -> false
      | Some loc -> String.equal loc ("/api/v1/users/" ^ id))
  | _ -> false

let user_operator_add_valid_id_with_dot =
  "PUT on /users/test.user succeeds (dot allowed)" @? fun () ->
  let id = "test.user" in
  let expect = info ("added Jane User (" ^ id ^ "): R-Operator") in
  match
    admin_put_request ~expect ~body:(`String operator_json) ("/users/" ^ id)
  with
  | _, Some (`Created, headers, _, _) -> (
      match Cohttp.Header.get headers "location" with
      | None -> false
      | Some loc -> String.equal loc ("/api/v1/users/" ^ id))
  | _ -> false

let user_operator_add_invalid_id4 =
  "PUT on /users/~user/ fails (empty ns)" @? fun () ->
  match admin_put_request ~body:(`String operator_json) "/users/~user/" with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let user_operator_add_invalid_id5 =
  "PUT on /users/user~/ fails (empty user id)" @? fun () ->
  match admin_put_request ~body:(`String operator_json) "/users/user~/" with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let user_operator_add_invalid_id_starts_with_underscore =
  "PUT on /users/_user fails (starts with underscore)" @? fun () ->
  match admin_put_request ~body:(`String operator_json) "/users/_user" with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let user_operator_add_invalid_id_starts_with_dash =
  "PUT on /users/-user fails (starts with dash)" @? fun () ->
  match admin_put_request ~body:(`String operator_json) "/users/-user" with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let user_operator_add_invalid_id_starts_with_dot =
  "PUT on /users/.user fails (starts with dot)" @? fun () ->
  match admin_put_request ~body:(`String operator_json) "/users/.user" with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let user_operator_delete_root_root =
  "DELETE on /users/operator succeeds" @? fun () ->
  let expect = info "removed (operator)" in
  match
    request ~expect ~hsm_state:(operational_mock ()) ~meth:`DELETE
      ~headers:admin_headers "/users/operator"
  with
  | _, Some (`No_content, _, _, _) -> true
  | _ -> false

let user_operator_delete_self =
  "DELETE on /users/namespace1~subadmin fails by self" @? fun () ->
  match
    request ~hsm_state:(operational_mock ()) ~meth:`DELETE
      ~headers:subadmin_headers "/users/namespace1~subadmin"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let user_operator_delete_not_found =
  "DELETE on /users/operator fails (not found)" @? fun () ->
  match
    request ~hsm_state:(operational_mock ()) ~meth:`DELETE
      ~headers:admin_headers "/users/op"
  with
  | _, Some (`Not_found, _, _, _) -> true
  | _ -> false

let user_operator_delete_invalid_id =
  "DELETE on /users/operator fails (invalid ID)" @? fun () ->
  match
    request ~hsm_state:(operational_mock ()) ~meth:`DELETE
      ~headers:admin_headers "/users//"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let user_operator_delete_fails =
  "DELETE on /users/operator fails (requires administrator privileges)"
  @? fun () ->
  let headers = auth_header "operator" "test2Passphrase" in
  match
    request ~hsm_state:(operational_mock ()) ~meth:`DELETE ~headers
      "/users/operator"
  with
  | _, Some (`Forbidden, _, _, _) -> true
  | _ -> false

let user_operator_delete_root_ns =
  "DELETE on /users/namespace1~suboperator fails as R-Admin" @? fun () ->
  let headers = admin_headers in
  match
    request
      ~hsm_state:(hsm_with_key ~and_namespace:"namespace1" ())
      ~meth:`DELETE ~headers "/users/namespace1~suboperator"
  with
  | _, Some (`Forbidden, _, _, _) -> true
  | _ -> false

let user_operator_delete_ns_ns =
  "DELETE on /users/namespace1~suboperator succeeds as N-Admin" @? fun () ->
  let headers = subadmin_headers in
  let expect = info {|removed (namespace1~suboperator)|} in
  match
    request ~expect
      ~hsm_state:(hsm_with_key ~and_namespace:"namespace1" ())
      ~meth:`DELETE ~headers "/users/namespace1~suboperator"
  with
  | _, Some (`No_content, _, _, _) -> true
  | _ -> false

let user_operator_delete_ns_ns_mismatch =
  "DELETE on /users/namespace2~suboperator fails as N-Admin from different \
   namespace"
  @? fun () ->
  let headers = subadmin_headers in
  match
    request
      ~hsm_state:(hsm_with_key ~and_namespace:"namespace1" ())
      ~meth:`DELETE ~headers "/users/namespace2~suboperator"
  with
  | _, Some (`Forbidden, _, _, _) -> true
  | _ -> false

let user_operator_delete_ns_root =
  "DELETE on /users/operator fails as an N-Admin" @? fun () ->
  let headers = subadmin_headers in
  match
    request
      ~hsm_state:(hsm_with_key ~and_namespace:"namespace1" ())
      ~meth:`DELETE ~headers "/users/operator"
  with
  | _, Some (`Forbidden, _, _, _) -> true
  | _ -> false

let user_op_delete_fails =
  "DELETE on /users/op fails (user does not exist)" @? fun () ->
  match
    request ~hsm_state:(operational_mock ()) ~meth:`DELETE
      ~headers:admin_headers "/users/op"
  with
  | _, Some (`Not_found, _, _, _) -> true
  | _ -> false

let user_operator_get =
  "GET on /users/operator succeeds" @? fun () ->
  match
    request ~hsm_state:(operational_mock ()) ~headers:admin_headers
      "/users/operator"
  with
  | _, Some (`OK, _, `String data, _) ->
      String.equal data {|{"realName":"operator","role":"Operator"}|}
  | _ -> false

let user_operator_get_not_found =
  "GET on /users/op returns not found" @? fun () ->
  match
    request ~hsm_state:(operational_mock ()) ~headers:admin_headers "/users/op"
  with
  | _, Some (`Not_found, _, _, _) -> true
  | _ -> false

let user_operator_get_invalid_id =
  "GET on /users// returns bad request" @? fun () ->
  match
    request ~hsm_state:(operational_mock ()) ~headers:admin_headers "/users//"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let user_operator_get_invalid_id2 =
  "GET on /users/<LONG ID>/ returns bad request" @? fun () ->
  let id =
    "1234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890"
  in
  match
    request ~hsm_state:(operational_mock ()) ~headers:admin_headers
      ("/users/" ^ id ^ "/")
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let user_operator_get_forbidden =
  "GET on /users/operator2/ returns forbidden" @? fun () ->
  match
    request ~hsm_state:(operational_mock ()) ~headers:operator_headers
      "/users/operator2/"
  with
  | _, Some (`Forbidden, _, _, _) -> true
  | _ -> false

let user_operator_tags_get =
  "GET on /users/operator/tags succeeds" @? fun () ->
  match
    request ~hsm_state:(operational_mock ()) ~headers:admin_headers
      "/users/operator/tags"
  with
  | _, Some (`OK, _, `String data, _) -> String.equal data {|["berlin"]|}
  | _ -> false

let user_operator_tags_get_invalid_id =
  "GET on /users/op/tags returns not found" @? fun () ->
  match
    request ~hsm_state:(operational_mock ()) ~headers:admin_headers
      "/users/op/tags"
  with
  | _, Some (`Not_found, _, _, _) -> true
  | _ -> false

let user_operator_tags_put =
  "PUT on /users/operator/tags/frankfurt returns 204 no content" @? fun () ->
  let expect = info "added a tag to operator (operator): \"frankfurt\"" in
  match
    request ~expect ~hsm_state:(operational_mock ()) ~meth:`PUT
      ~headers:admin_headers "/users/operator/tags/frankfurt"
  with
  | _, Some (`No_content, _, _, _) -> true
  | _ -> false

let user_operator_tags_put_twice =
  "PUT on /users/operator/tags/berlin returns 304 not modified" @? fun () ->
  match
    request ~hsm_state:(operational_mock ()) ~meth:`PUT ~headers:admin_headers
      "/users/operator/tags/berlin"
  with
  | _, Some (`Not_modified, _, _, _) -> true
  | _ -> false

let user_operator_tags_put_invalid_id =
  "PUT on /users/operator/tags/+=< returns bad request" @? fun () ->
  match
    request ~hsm_state:(operational_mock ()) ~meth:`PUT ~headers:admin_headers
      "/users/operator/tags/+=<"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let user_operator_tags_delete =
  "DELETE on /users/operator/tags/berlin returns no content" @? fun () ->
  let expect = info "removed a tag from operator (operator): \"berlin\"" in
  match
    request ~expect ~hsm_state:(operational_mock ()) ~meth:`DELETE
      ~headers:admin_headers "/users/operator/tags/berlin"
  with
  | _, Some (`No_content, _, _, _) -> true
  | _ -> false

let user_operator_tags_delete_not_found =
  "DELETE on /users/operator/tags/frankfurt returns not found" @? fun () ->
  match
    request ~hsm_state:(operational_mock ()) ~meth:`DELETE
      ~headers:admin_headers "/users/operator/tags/frankfurt"
  with
  | _, Some (`Not_found, _, _, _) -> true
  | _ -> false

let user_backup_tags_get_not_operator =
  "GET on /users/backup/tags returns not found" @? fun () ->
  match
    request ~hsm_state:(operational_mock ()) ~headers:admin_headers
      "/users/backup/tags"
  with
  | _, Some (`Not_found, _, _, _) -> true
  | _ -> false

let user_backup_tags_put_not_operator =
  "PUT on /users/backup/tags returns bad request" @? fun () ->
  match
    request ~hsm_state:(operational_mock ()) ~meth:`PUT ~headers:admin_headers
      "/users/backup/tags/frankfurt"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let user_version_get_bad_request =
  "GET on /users/.version returns bad request" @? fun () ->
  match
    request ~hsm_state:(operational_mock ()) ~headers:admin_headers
      "/users/.version"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let user_version_delete_fails_invalid_id =
  "DELETE on /users/.version fails" @? fun () ->
  match
    request ~hsm_state:(operational_mock ()) ~meth:`DELETE
      ~headers:admin_headers "/users/.version"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let user_passphrase_post =
  "POST on /users/admin/passphrase succeeds" @? fun () ->
  let new_passphrase = "my super new passphrase" in
  let expect = info "changed admin (admin) passphrase" in
  match
    admin_post_request ~expect
      ~body:(`String ("{\"passphrase\":\"" ^ new_passphrase ^ "\"}"))
      "/users/admin/passphrase"
  with
  | hsm_state, Some (`No_content, _, _, _) -> (
      let headers = auth_header "admin" new_passphrase in
      match request ~hsm_state ~headers "/users/admin" with
      | _, Some (`OK, _, _, _) -> (
          match
            request ~hsm_state ~meth:`GET ~headers:admin_headers "/users/admin"
          with
          | _, Some (`Unauthorized, _, _, _) -> true
          | _ -> false)
      | _ -> false)
  | _ -> false

let user_passphrase_operator_post =
  "POST on /users/operator/passphrase succeeds" @? fun () ->
  let headers = auth_header "operator" "test2Passphrase" in
  let new_passphrase = "my super new passphrase" in
  let expect = info "changed operator (operator) passphrase" in
  match
    request ~expect ~hsm_state:(operational_mock ())
      ~body:(`String ("{\"passphrase\":\"" ^ new_passphrase ^ "\"}"))
      ~meth:`POST ~headers "/users/operator/passphrase"
  with
  | _, Some (`No_content, _, _, _) -> true
  | _ -> false

let user_passphrase_suboperator_post_root_ns_existing =
  "POST on /users/namespace1~suboperator/passphrase from R-Admin fails if \
   namespace exists"
  @? fun () ->
  let new_passphrase = "my super new passphrase" in
  match
    request ~hsm_state:(operational_mock ())
      ~body:(`String ("{\"passphrase\":\"" ^ new_passphrase ^ "\"}"))
      ~meth:`POST ~headers:admin_headers
      "/users/namespace1~suboperator/passphrase"
  with
  | _, Some (`Forbidden, _, _, _) -> true
  | _ -> false

let user_passphrase_suboperator_post_root_ns =
  "POST on /users/namespace1~suboperator/passphrase from R-Admin succeeds if \
   namespace does not exists"
  @? fun () ->
  let new_passphrase = "my super new passphrase" in
  let hsm_state =
    let expect = info "removed (namespace1)" in
    match
      request ~expect ~hsm_state:(operational_mock ()) ~meth:`DELETE
        ~headers:admin_headers "/namespaces/namespace1"
    with
    | hsm_state, Some (`No_content, _, _, _) -> hsm_state
    | _ -> assert false
  in
  let expect = info "changed namespace1~suboperator (suboperator) passphrase" in
  match
    request ~expect ~hsm_state
      ~body:(`String ("{\"passphrase\":\"" ^ new_passphrase ^ "\"}"))
      ~meth:`POST ~headers:admin_headers
      "/users/namespace1~suboperator/passphrase"
  with
  | _, Some (`No_content, _, _, _) -> true
  | _ -> false

let user_passphrase_suboperator_post_ns_ns =
  "POST on /users/namespace1~suboperator/passphrase from N-Admin succeeds"
  @? fun () ->
  let new_passphrase = "my super new passphrase" in
  let expect = info "changed namespace1~suboperator (suboperator) passphrase" in
  match
    request ~expect ~hsm_state:(operational_mock ())
      ~body:(`String ("{\"passphrase\":\"" ^ new_passphrase ^ "\"}"))
      ~meth:`POST ~headers:subadmin_headers
      "/users/namespace1~suboperator/passphrase"
  with
  | _, Some (`No_content, _, _, _) -> true
  | _ -> false

let user_passphrase_suboperator_post_ns_ns_mismatch =
  "POST on /users/namespace2~suboperator/passphrase fails as  N-Admin from \
   different namespace"
  @? fun () ->
  let new_passphrase = "my super new passphrase" in
  match
    request ~hsm_state:(operational_mock ())
      ~body:(`String ("{\"passphrase\":\"" ^ new_passphrase ^ "\"}"))
      ~meth:`POST ~headers:subadmin_headers
      "/users/namespace2~suboperator/passphrase"
  with
  | _, Some (`Forbidden, _, _, _) -> true
  | _ -> false

let user_passphrase_suboperator_post_ns_root =
  "POST on /users/operator/passphrase from N-Admin fails" @? fun () ->
  let new_passphrase = "my super new passphrase" in
  match
    request ~hsm_state:(operational_mock ())
      ~body:(`String ("{\"passphrase\":\"" ^ new_passphrase ^ "\"}"))
      ~meth:`POST ~headers:subadmin_headers "/users/operator/passphrase"
  with
  | _, Some (`Forbidden, _, _, _) -> true
  | _ -> false

let user_passphrase_administrator_post =
  "POST on /users/admin/passphrase fails as operator" @? fun () ->
  let headers = auth_header "operator" "test2Passphrase" in
  let new_passphrase = "my super new passphrase" in
  match
    request ~hsm_state:(operational_mock ())
      ~body:(`String ("{\"passphrase\":\"" ^ new_passphrase ^ "\"}"))
      ~meth:`POST ~headers "/users/admin/passphrase"
  with
  | _, Some (`Forbidden, _, _, _) -> true
  | _ -> false

let user_passphrase_post_fails_not_found =
  "POST on /users/foobar/passphrase fails (not found)" @? fun () ->
  let new_passphrase = "my super new passphrase" in
  match
    admin_post_request
      ~body:(`String ("{\"passphrase\":\"" ^ new_passphrase ^ "\"}"))
      "/users/foobar/passphrase"
  with
  | _, Some (`Not_found, _, _, _) -> true
  | _ -> false

let user_passphrase_post_fails_invalid_id =
  "POST on /users//passphrase fails (invalid ID)" @? fun () ->
  let new_passphrase = "my super new passphrase" in
  match
    admin_post_request
      ~body:(`String ("{\"passphrase\":\"" ^ new_passphrase ^ "\"}"))
      "/users//passphrase"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let keys_get =
  "GET on /keys succeeds" @? fun () ->
  match
    request ~headers:admin_headers ~hsm_state:(operational_mock ()) "/keys"
  with
  | _, Some (`OK, _, `String body, _) -> String.equal body "[]"
  | _ -> false

let keys_get_namespace =
  "GET on /keys lists only key in caller's namespace" @? fun () ->
  let n1 =
    match
      request ~headers:subadmin_headers
        ~hsm_state:(hsm_with_key ~and_namespace:"namespace1" ())
        "/keys"
    with
    | _, Some (`OK, _, `String body, _) ->
        String.equal body {|[{"id":"subKeyID"}]|}
    | _ -> false
  in
  let n2 =
    match
      request ~headers:admin_headers
        ~hsm_state:(hsm_with_key ~and_namespace:"namespace1" ())
        "/keys"
    with
    | _, Some (`OK, _, `String body, _) ->
        String.equal body {|[{"id":"keyID"}]|}
    | _ -> false
  in
  let n3 =
    match
      request ~headers:subadmin_headers ~hsm_state:(hsm_with_key ()) "/keys"
    with
    | _, Some (`OK, _, `String body, _) -> String.equal body "[]"
    | _ -> false
  in
  let n4 =
    match
      request ~headers:admin_headers ~hsm_state:(hsm_with_key ()) "/keys"
    with
    | _, Some (`OK, _, `String body, _) ->
        String.equal body {|[{"id":"keyID"}]|}
    | _ -> false
  in
  n1 && n2 && n3 && n4

let key_json =
  {| { mechanisms: [ "RSA_Signature_PKCS1" ], type: "RSA", private: { primeP: "+hsFcOCzFRwQMwuLaFjpv6pMv6BcqmcRBBWbVaWzpaq6+ag4dRpy0tIF1852zyCYqkGu5uTkHt6ndJPfKnJISQ==", primeQ : "wxq55QRL62Z+1IrsBM6h/YBcfTHnbiojepFPAakJAU0P0j+9gsHBbPgb2iFMhQyEj0bIKdfWhaAS1oqj6awsMw==", publicExponent : "AQAB" } } |}

let keys_get_namespace_seq =
  "GET on /keys behaves as intended w.r.t. namespace creation/deletion"
  @? fun () ->
  (* Create user in non-existing namespace *)
  let sa3_json =
    {| { realName: "N-Admin", role: "Administrator", passphrase: "ppppppppp3" } |}
  in
  let headers = auth_header "namespace3~subadmin3" "ppppppppp3" in
  let hsm_state = operational_mock () in
  let hsm_state =
    let expect = info "added N-Admin (namespace3~subadmin3): R-Administrator" in
    match
      admin_put_request ~expect ~hsm_state ~body:(`String sa3_json)
        "/users/namespace3~subadmin3"
    with
    | state, Some (`Created, _, _, _) -> state
    | _ -> Alcotest.fail "user creation failed"
  in
  (* User cannot list its namespace keys *)
  let () =
    match request ~meth:`GET ~headers ~hsm_state "/keys" with
    | _, Some (`Forbidden, _, _, _) -> ()
    | _ -> Alcotest.fail "GET /keys/ did not return 403"
  in
  (* Create the namespace *)
  let hsm_state =
    let expect = info "created (namespace3)" in
    match admin_put_request ~expect ~hsm_state "/namespaces/namespace3" with
    | state, Some (`No_content, _, _, _) -> state
    | _ -> Alcotest.fail "namespace creation failed"
  in
  (* Create a key *)
  let hsm_state =
    let expect = info "created (keyID)" in
    match
      request ~meth:`PUT ~headers ~hsm_state ~expect ~body:(`String key_json)
        "/keys/keyID"
    with
    | state, Some (`No_content, _, _, _) -> state
    | _ -> Alcotest.fail "key creation failed"
  in
  (* User can now list the keys *)
  let () =
    match request ~meth:`GET ~headers ~hsm_state "/keys" with
    | _, Some (`OK, _, `String body, _) ->
        let expect = {|[{"id":"keyID"}]|} in
        Alcotest.(check string "key list is the same" body expect)
    | _ -> Alcotest.fail "GET /keys/ did not return 403"
  in
  (* User deletion by admin forbidden *)
  let () =
    match
      request ~meth:`DELETE ~headers:admin_headers ~hsm_state
        "/users/namespace3~subadmin3"
    with
    | _, Some (`Forbidden, _, _, _) -> ()
    | _ -> Alcotest.fail "user deletion succeeded"
  in
  (* Delete namespace *)
  let hsm_state =
    let expect = info "removed (namespace3)" ^ info "removed (keyID)" in
    match
      request ~meth:`DELETE ~headers:admin_headers ~expect ~hsm_state
        "/namespaces/namespace3"
    with
    | state, Some (`No_content, _, _, _) -> state
    | _ -> Alcotest.fail "namespace deletion failed"
  in
  (* User cannot list its namespace keys, again *)
  let () =
    match request ~meth:`GET ~headers ~hsm_state "/keys" with
    | _, Some (`Forbidden, _, _, _) -> ()
    | _ -> Alcotest.fail "GET /keys/ did not return 403"
  in
  (* User deletion by admin succeeds *)
  let () =
    let expect = info "removed (namespace3~subadmin3)" in
    match
      request ~meth:`DELETE ~headers:admin_headers ~expect ~hsm_state
        "/users/namespace3~subadmin3"
    with
    | _, Some (`No_content, _, _, _) -> ()
    | _ -> Alcotest.fail "user deletion failed"
  in
  true

let keys_post_json =
  "POST on /keys succeeds" @? fun () ->
  let expect = info "created (xxxx)" in
  match admin_post_request ~expect ~body:(`String key_json) "/keys" with
  | _, Some (`Created, headers, body, _) -> (
      match Cohttp.Header.get headers "location" with
      | None -> false
      | Some loc ->
          (* /api/v1/keys/<keyid> *)
          let header_check =
            List.length (Astring.String.cuts ~empty:false ~sep:"/" loc) = 4
          in
          header_check && check_body_id body (extract_location_id loc))
  | _ -> false

let key_pem =
  {|-----BEGIN PRIVATE KEY-----
MIICeAIBADANBgkqhkiG9w0BAQEFAASCAmIwggJeAgEAAoGBAL6csYDN7EOaO+QN
mn92flj6m93rK9hz82MPHuxqiBVhqIYeZaAqIoxoly69jEN+/OJWx5JQhsIkWKR8
GVuLfIXoP5+7Sbbj1+9WU54lybyPj9oplNq+WY5U6lXgFLR8rbRpq8mJw31hZ/X6
rjQnJDrtBDsNmj0bRA33uc8bPPKLAgMBAAECgYBU6mF5TEOQ6kj8E8NcPWGUKjD9
8CKcTyuCWd4g3GS7gcId3bTQYXT6sC2JuQ+fkhb+jkJiQFWIb8C9pjt1uPJDvxir
SwBPm4sRWIKTmXVH4rMJ1K/rhPd4biei5E+tVRuxc4Ml4b3zqnIxfCa7BIDqTmc4
rJHR6S+HU0Hr4NAIwQJBAPobBXDgsxUcEDMLi2hY6b+qTL+gXKpnEQQVm1Wls6Wq
uvmoOHUactLSBdfOds8gmKpBrubk5B7ep3ST3ypySEkCQQDDGrnlBEvrZn7UiuwE
zqH9gFx9MeduKiN6kU8BqQkBTQ/SP72CwcFs+BvaIUyFDISPRsgp19aFoBLWiqPp
rCwzAkEAjXnbig6RPs+xGi7dnRkuoIzk/UDpKjtDFNxkEf65sGzzd2YBCbz8VuUX
CQxxiJkXwreFCHdR02R/tSIwiwI6gQJBAMK+gp9eUol9nUt5/2ws9PSck7VDgsYr
uY42TK5Tk3GBAjHS/c7up6ulW+e3JTII9Kgu9s0NbEulJCiR6lrsSJECQQC5PtvX
Md8AsPjClPZa3yUjpRaBeOvFmYMVH/scXXy+hxJJwz/tl+Gtde1Gf/CeDw5TEcQy
+7ZxYTUvsOssyznW
-----END PRIVATE KEY-----|}

let keys_post_pem =
  "POST on /keys succeeds" @? fun () ->
  let params =
    {|{ mechanisms: [ "RSA_Signature_PKCS1" ], restrictions: { tags: [ "munich" ] } }|}
  in
  let expect =
    multipart_log ^ info "created (xxxx)" ^ info "tags (xxxx): [\"munich\"]"
  in
  let content_type, body =
    create_multipart_request [ ("arguments", params); ("backup_data", key_pem) ]
  in
  match
    admin_post_request ~expect ~content_type ~body:(`String body) "/keys"
  with
  | _, Some (`Created, headers, body, _) -> (
      match Cohttp.Header.get headers "location" with
      | None -> false
      | Some loc ->
          (* /api/v1/keys/<keyid> *)
          let header_check =
            List.length (Astring.String.cuts ~empty:false ~sep:"/" loc) = 4
          in
          header_check && check_body_id body (extract_location_id loc))
  | _ -> false

let keys_generate =
  let generate_json =
    {|{ mechanisms: [ "RSA_Decryption_PKCS1" ], type: "RSA", length: 2048 }|}
  in
  "POST on /keys/generate succeeds" @? fun () ->
  let expect = info "created (xxxx)" in
  match
    admin_post_request ~expect ~body:(`String generate_json) "/keys/generate"
  with
  | _, Some (`Created, headers, body, _) -> (
      match Cohttp.Header.get headers "location" with
      | None -> false
      | Some loc ->
          (* /api/v1/keys/<keyid> *)
          let header_check =
            List.length (Astring.String.cuts ~empty:false ~sep:"/" loc) = 4
          in
          header_check && check_body_id body (extract_location_id loc))
  | _ -> false

let keys_generate_invalid_id =
  let generate_json =
    {|{ mechanisms: [ "RSA_Decryption_PKCS1" ], type: "RSA", length: 2048, id: "&*&*&*" }|}
  in
  "POST on /keys/generate with invalid ID fails" @? fun () ->
  match admin_post_request ~body:(`String generate_json) "/keys/generate" with
  | _, Some (`Bad_request, _, `String reply, _) ->
      let expected =
        {|{"message":"ID may only contain alphanumeric characters, underscores, dashes, and dots."}|}
      in
      String.equal reply expected
  | _ -> false

let keys_generate_valid_id_with_dash =
  let generate_json =
    {|{ mechanisms: [ "RSA_Decryption_PKCS1" ], type: "RSA", length: 2048, id: "test-key" }|}
  in
  "POST on /keys/generate with dash ID succeeds" @? fun () ->
  let expect = info "created (test-key)" in
  match
    admin_post_request ~expect ~body:(`String generate_json) "/keys/generate"
  with
  | _, Some (`Created, headers, _, _) -> (
      match Cohttp.Header.get headers "location" with
      | None -> false
      | Some loc -> String.equal loc "/api/v1/keys/test-key")
  | _ -> false

let keys_generate_valid_id_with_underscore =
  let generate_json =
    {|{ mechanisms: [ "RSA_Decryption_PKCS1" ], type: "RSA", length: 2048, id: "test_key" }|}
  in
  "POST on /keys/generate with underscore ID succeeds" @? fun () ->
  let expect = info "created (test_key)" in
  match
    admin_post_request ~expect ~body:(`String generate_json) "/keys/generate"
  with
  | _, Some (`Created, headers, _, _) -> (
      match Cohttp.Header.get headers "location" with
      | None -> false
      | Some loc -> String.equal loc "/api/v1/keys/test_key")
  | _ -> false

let keys_generate_valid_id_with_dot =
  let generate_json =
    {|{ mechanisms: [ "RSA_Decryption_PKCS1" ], type: "RSA", length: 2048, id: "test.key" }|}
  in
  "POST on /keys/generate with dot ID succeeds" @? fun () ->
  let expect = info "created (test.key)" in
  match
    admin_post_request ~expect ~body:(`String generate_json) "/keys/generate"
  with
  | _, Some (`Created, headers, _, _) -> (
      match Cohttp.Header.get headers "location" with
      | None -> false
      | Some loc -> String.equal loc "/api/v1/keys/test.key")
  | _ -> false

let keys_generate_invalid_id_starts_with_underscore =
  let generate_json =
    {|{ mechanisms: [ "RSA_Decryption_PKCS1" ], type: "RSA", length: 2048, id: "_key" }|}
  in
  "POST on /keys/generate with ID starting with underscore fails" @? fun () ->
  match admin_post_request ~body:(`String generate_json) "/keys/generate" with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let keys_generate_invalid_id_starts_with_dash =
  let generate_json =
    {|{ mechanisms: [ "RSA_Decryption_PKCS1" ], type: "RSA", length: 2048, id: "-key" }|}
  in
  "POST on /keys/generate with ID starting with dash fails" @? fun () ->
  match admin_post_request ~body:(`String generate_json) "/keys/generate" with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let keys_generate_invalid_id_starts_with_dot =
  let generate_json =
    {|{ mechanisms: [ "RSA_Decryption_PKCS1" ], type: "RSA", length: 2048, id: ".key" }|}
  in
  "POST on /keys/generate with ID starting with dot fails" @? fun () ->
  match admin_post_request ~body:(`String generate_json) "/keys/generate" with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let keys_generate_invalid_id_utf8 =
  let generate_json =
    {|{ mechanisms: [ "RSA_Decryption_PKCS1" ], type: "RSA", length: 2048, id: "küy" }|}
  in
  {|POST on /keys/generate with ID with küy fails|} @? fun () ->
  match admin_post_request ~body:(`String generate_json) "/keys/generate" with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let keys_generate_invalid_id_length =
  let generate_json =
    {|{ mechanisms: [ "RSA_Decryption_PKCS1" ], type: "RSA", length: 2048, id: "1234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890" }|}
  in
  "POST on /keys/generate with invalid ID fails" @? fun () ->
  match admin_post_request ~body:(`String generate_json) "/keys/generate" with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let keys_generate_invalid_mech =
  let generate_json =
    {|{ mechanisms: [ "EdDSA_Signature" ], type: "RSA", length: 2048, id: "1234" }|}
  in
  "POST on /keys/generate with invalid mechanism fails" @? fun () ->
  match admin_post_request ~body:(`String generate_json) "/keys/generate" with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let keys_generate_no_mech =
  let generate_json =
    {|{ mechanisms: [ ], type: "RSA", length: 2048, id: "1234" }|}
  in
  "POST on /keys/generate with no mechanism fails" @? fun () ->
  match admin_post_request ~body:(`String generate_json) "/keys/generate" with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let keys_generate_ed25519 =
  "POST on /keys/generate with ED25519 succeeds" @? fun () ->
  let generate_ed25519 =
    {|{ mechanisms: [ "EdDSA_Signature" ], type: "Curve25519" }|}
  in
  let expect = info "created (xxxx)" in
  match
    admin_post_request ~expect ~body:(`String generate_ed25519) "/keys/generate"
  with
  | _, Some (`Created, headers, body, _) -> (
      match Cohttp.Header.get headers "location" with
      | None -> false
      | Some loc ->
          (* /api/v1/keys/<keyid> *)
          let header_check =
            List.length (Astring.String.cuts ~empty:false ~sep:"/" loc) = 4
          in
          header_check && check_body_id body (extract_location_id loc))
  | _ -> false

let keys_generate_ed25519_explicit_keyid =
  "POST on /keys/generate with ED25519 succeeds (with explicit key ID)"
  @? fun () ->
  let generate_ed25519 =
    {|{ mechanisms: [ "EdDSA_Signature" ], type: "Curve25519", "id": "mynewkey" }|}
  in
  let expect = info "created (mynewkey)" in
  match
    admin_post_request ~expect ~body:(`String generate_ed25519) "/keys/generate"
  with
  | _, Some (`Created, headers, body, _) -> (
      match Cohttp.Header.get headers "location" with
      | None -> false
      | Some loc ->
          let header_check = String.equal loc "/api/v1/keys/mynewkey" in
          header_check && check_body_id body "mynewkey")
  | _ -> false

let keys_generate_ed25519_fail =
  let generate_ed25519 =
    {|{ mechanisms: [ "RSA_Decryption_PKCS1" ], type: "Curve25519" }|}
  in
  "POST on /keys/generate with ED25519 fails (wrong mechanism)" @? fun () ->
  match
    admin_post_request ~body:(`String generate_ed25519) "/keys/generate"
  with
  | _, Some (`Bad_request, headers, _, _) -> (
      match Cohttp.Header.get headers "location" with
      | None -> true
      | Some _ -> false)
  | _ -> false

let rec iter_valid_utf8 f start =
  f start;
  if start < Uchar.max then (iter_valid_utf8 [@tailcall]) f (Uchar.succ start)

let iter_valid_utf8 f = iter_valid_utf8 f Uchar.min

let keys_generate_labels_ok_small =
  Alcotest.test_case "POST on /keys/generate with a small valid label succeeds"
    `Quick
  @@ fun () ->
  let generate_json =
    {|{ mechanisms: [ "RSA_Decryption_PKCS1" ], type: "RSA", length: 2048, label: "LABEL" }|}
  in
  let expect = info "created (xxxx)" in
  admin_post_request ~expect ~body:(`String generate_json) "/keys/generate"
  |> returns_string ~with_status:`Created
  |> ignore

let keys_generate_labels_ok =
  Alcotest.test_case "POST on /keys/generate with a valid label succeeds" `Quick
  @@ fun () ->
  let expect = info "created (xxxx)" in
  let generate_json =
    {|{ mechanisms: [ "RSA_Decryption_PKCS1" ], type: "RSA", length: 2048, label: "labeltest✓" }|}
  in
  admin_post_request ~expect ~body:(`String generate_json) "/keys/generate"
  |> returns_string ~with_status:`Created
  |> ignore

let keys_generate_labels_fail =
  Alcotest.test_case "POST on /keys/generate with a bad label succeeds" `Quick
  @@ fun () ->
  let generate_json =
    {|{ mechanisms: [ "RSA_Decryption_PKCS1" ], type: "RSA", length: 2048, label: "\xc0\xaf"}|}
  in
  admin_post_request ~body:(`String generate_json) "/keys/generate"
  |> returns_string ~with_status:`Bad_request
  |> ignore

let keys_generate_generic =
  "POST on /keys/generate with Generic succeeds" @? fun () ->
  let generate_generic =
    {|{ mechanisms: [ "AES_Encryption_CBC" ], type: "Generic", length: 256 }|}
  in
  let expect = info "created (xxxx)" in
  match
    admin_post_request ~expect ~body:(`String generate_generic) "/keys/generate"
  with
  | _, Some (`Created, headers, body, _) -> (
      match Cohttp.Header.get headers "location" with
      | None -> false
      | Some loc ->
          (* /api/v1/keys/<keyid> *)
          let header_check =
            List.length (Astring.String.cuts ~empty:false ~sep:"/" loc) = 4
          in
          header_check && check_body_id body (extract_location_id loc))
  | _ -> false

let keys_generate_generic_fail =
  let generate_generic =
    {|{ mechanisms: [ "EdDSA_Signature" ], type: "Generic", length: 256 }|}
  in
  "POST on /keys/generate with Generic fails (wrong mechanism)" @? fun () ->
  match
    admin_post_request ~body:(`String generate_generic) "/keys/generate"
  with
  | _, Some (`Bad_request, headers, _, _) -> (
      match Cohttp.Header.get headers "location" with
      | None -> true
      | Some _ -> false)
  | _ -> false

let keys_key_glob =
  "GET on /keys/pfx* returns matching keys" @? fun () ->
  match
    request ~headers:admin_headers ~hsm_state:(hsm_with_key ()) "/keys/k*"
  with
  | _, Some (`OK, _, `String body, _) -> String.equal body {|[{"id":"keyID"}]|}
  | _ -> false

let keys_key_glob_invalid =
  "GET on /keys/* fails" @? fun () ->
  match
    request ~headers:admin_headers ~hsm_state:(hsm_with_key ()) "/keys/*"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let keys_key_glob_empty =
  "GET on /keys/pfx* returns empty list if nothing matches" @? fun () ->
  match
    request ~headers:admin_headers ~hsm_state:(hsm_with_key ())
      "/keys/impossibleprefix*"
  with
  | _, Some (`OK, _, `String body, _) -> String.equal body {|[]|}
  | _ -> false

let keys_key_glob_ns =
  "GET on /keys/pfx* behaves like /keys w.r.t. namespaces" @? fun () ->
  let n1 =
    match
      request ~headers:subadmin_headers
        ~hsm_state:(hsm_with_key ~and_namespace:"namespace1" ())
        "/keys/s*"
    with
    | _, Some (`OK, _, `String body, _) ->
        String.equal body {|[{"id":"subKeyID"}]|}
    | _ -> false
  in
  let n2 =
    match
      request ~headers:admin_headers
        ~hsm_state:(hsm_with_key ~and_namespace:"namespace1" ())
        "/keys/k*"
    with
    | _, Some (`OK, _, `String body, _) ->
        String.equal body {|[{"id":"keyID"}]|}
    | _ -> false
  in
  let n3 =
    match
      request ~headers:subadmin_headers ~hsm_state:(hsm_with_key ()) "/keys/x*"
    with
    | _, Some (`OK, _, `String body, _) -> String.equal body "[]"
    | _ -> false
  in
  let n4 =
    match
      request ~headers:admin_headers ~hsm_state:(hsm_with_key ()) "/keys/k*"
    with
    | _, Some (`OK, _, `String body, _) ->
        String.equal body {|[{"id":"keyID"}]|}
    | _ -> false
  in
  n1 && n2 && n3 && n4

let keys_key_get =
  "GET on /keys/keyID succeeds" @? fun () ->
  match
    request ~headers:admin_headers ~hsm_state:(hsm_with_key ()) "/keys/keyID"
  with
  | _, Some (`OK, _, `String data, _) -> (
      let json_data = Yojson.Safe.from_string data in
      match json_data with
      | `Assoc xs ->
          List.exists
            (fun (k, v) ->
              k = "mechanisms" && match v with `List _ -> true | _ -> false)
            xs
          && List.exists
               (fun (k, v) ->
                 k = "type"
                 && match v with `String a -> a = "RSA" | _ -> false)
               xs
          && List.exists
               (fun (k, v) ->
                 k = "operations" && match v with `Int _ -> true | _ -> false)
               xs
          && List.exists
               (fun (k, v) ->
                 k = "public"
                 &&
                 match v with
                 | `Assoc a ->
                     List.exists
                       (fun (k, v) ->
                         k = "modulus"
                         && match v with `String _ -> true | _ -> false)
                       a
                     && List.exists
                          (fun (k, v) ->
                            k = "publicExponent"
                            && match v with `String _ -> true | _ -> false)
                          a
                     && List.length a = 2
                 | _ -> false)
               xs
          && List.for_all
               (fun (k, v) ->
                 k <> "label" || match v with `String _ -> true | _ -> false)
               xs
          &&
          let len = List.length xs in
          len == 5 || len == 6
      | _ -> false)
  | _ -> false

let keys_key_get_not_found =
  "GET on /keys/keyID fails (ID not found)" @? fun () ->
  match
    request ~headers:admin_headers ~hsm_state:(hsm_with_key ()) "/keys/keyID2"
  with
  | _, Some (`Not_found, _, _, _) -> true
  | _ -> false

let keys_key_get_invalid_id =
  "GET on /keys/keyID fails (invalid ID)" @? fun () ->
  match
    request ~headers:admin_headers ~hsm_state:(hsm_with_key ()) "/keys//"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let keys_key_get_invalid_id2 =
  "GET on /keys/keyID fails (invalid ID)" @? fun () ->
  match
    request ~headers:admin_headers ~hsm_state:(hsm_with_key ()) "/keys/--"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let keys_key_put_json =
  "PUT on /keys/keyID succeeds" @? fun () ->
  let expect = info "created (keyID)" in
  match admin_put_request ~expect ~body:(`String key_json) "/keys/keyID" with
  | _, Some (`No_content, _, _, _) -> true
  | _ -> false

let keys_key_put_pem =
  "PUT on /keys/keyID succeeds" @? fun () ->
  let expect =
    multipart_log ^ info "created (keyID)" ^ info "tags (keyID): [\"munich\"]"
  in
  let params =
    {|{ mechanisms: [ "RSA_Signature_PKCS1" ], restrictions: { tags: [ "munich" ] } }|}
  in
  let content_type, body =
    create_multipart_request [ ("arguments", params); ("backup_data", key_pem) ]
  in
  match
    admin_put_request ~expect ~content_type ~body:(`String body) "/keys/keyID"
  with
  | _, Some (`No_content, _, _, _) -> true
  | _ -> false

let keys_key_put_already_there =
  "PUT on existing /keys/keyID fails" @? fun () ->
  match
    admin_put_request ~hsm_state:(hsm_with_key ()) ~body:(`String key_json)
      "/keys/keyID"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let keys_key_put_invalid_id =
  "PUT on /keys/keyID fails (invalid ID)" @? fun () ->
  match admin_put_request ~body:(`String key_json) "/keys//" with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let keys_key_put_invalid_utf8_id =
  "PUT on /keys/keyID fails (invalid UTF-8 ID)" @? fun () ->
  match admin_put_request ~body:(`String key_json) "/keys/küy" with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let keys_key_delete =
  "DELETE on /keys/keyID succeeds" @? fun () ->
  let expect = info "removed (keyID)" in
  match
    request ~expect ~meth:`DELETE ~headers:admin_headers
      ~hsm_state:(hsm_with_key ()) "/keys/keyID"
  with
  | _, Some (`No_content, _, _, _) -> true
  | _ -> false

let keys_key_delete_not_found =
  "DELETE on /keys/keyID fails (ID not found)" @? fun () ->
  match
    request ~meth:`DELETE ~headers:admin_headers ~hsm_state:(hsm_with_key ())
      "/keys/keyID2"
  with
  | _, Some (`Not_found, _, _, _) -> true
  | _ -> false

let keys_key_delete_invalid_id =
  "DELETE on /keys/keyID fails (invalid ID)" @? fun () ->
  match
    request ~meth:`DELETE ~headers:admin_headers ~hsm_state:(hsm_with_key ())
      "/keys//"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let admin_keys_key_public_pem =
  "GET on /keys/keyID/public.pem succeeds" @? fun () ->
  match
    request ~headers:admin_headers ~hsm_state:(hsm_with_key ())
      "/keys/keyID/public.pem"
  with
  | _, Some (`OK, _, _, _) -> true
  | _ -> false

let operator_keys_key_public_pem =
  "GET on /keys/keyID/public.pem succeeds" @? fun () ->
  match
    request ~headers:operator_headers ~hsm_state:(hsm_with_key ())
      "/keys/keyID/public.pem"
  with
  | _, Some (`OK, _, _, _) -> true
  | _ -> false

let operator_keys_key_public_pem_not_found =
  "GET on /keys/keyID/public.pem fails (ID not found)" @? fun () ->
  match
    request ~headers:operator_headers ~hsm_state:(hsm_with_key ())
      "/keys/keyID2/public.pem"
  with
  | _, Some (`Not_found, _, _, _) -> true
  | _ -> false

let operator_keys_key_public_pem_invalid_id =
  "GET on /keys/keyID/public.pem fails (invalid ID)" @? fun () ->
  match
    request ~headers:operator_headers ~hsm_state:(hsm_with_key ())
      "/keys//public.pem"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let admin_keys_key_csr_pem =
  "POST on /keys/keyID/csr.pem succeeds" @? fun () ->
  match
    admin_post_request ~body:(`String subject) ~hsm_state:(hsm_with_key ())
      "/keys/keyID/csr.pem"
  with
  | _, Some (`OK, headers, `String body, _) -> (
      match Cohttp.Header.get headers "content-type" with
      | None -> false
      | Some ct -> (
          String.equal ct "application/x-pem-file"
          &&
          match X509.Signing_request.decode_pem body with
          | Ok _ -> true
          | Error _ -> false))
  | _ -> false

let operator_keys_key_csr_pem =
  "POST on /keys/keyID/csr.pem succeeds" @? fun () ->
  match
    request ~meth:`POST ~headers:operator_headers ~body:(`String subject)
      ~hsm_state:(hsm_with_key ()) "/keys/keyID/csr.pem"
  with
  | _, Some (`OK, _, _, _) -> true
  | _ -> false

let operator_keys_key_csr_pem_common_name_only =
  "POST on /keys/keyID/csr.pem succeeds with only common name" @? fun () ->
  match
    request ~meth:`POST ~headers:operator_headers
      ~body:(`String common_name_only) ~hsm_state:(hsm_with_key ())
      "/keys/keyID/csr.pem"
  with
  | _, Some (`OK, _, _, _) -> true
  | _ -> false

let operator_keys_key_csr_pem_no_common_name =
  "POST on /keys/keyID/csr.pem fails (no common name)" @? fun () ->
  match
    request ~meth:`POST ~headers:operator_headers ~body:(`String bad_subject)
      ~hsm_state:(hsm_with_key ()) "/keys/keyID/csr.pem"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let operator_keys_key_csr_pem_san =
  "POST on /keys/keyID/csr.pem contains SAN extension with common name"
  @? fun () ->
  match
    request ~meth:`POST ~headers:operator_headers ~body:(`String subject)
      ~hsm_state:(hsm_with_key ()) "/keys/keyID/csr.pem"
  with
  | _, Some (`OK, _, `String body, _) -> (
      match X509.Signing_request.decode_pem body with
      | Ok csr -> (
          let info = X509.Signing_request.info csr in
          match X509.Signing_request.Ext.find Extensions info.extensions with
          | Some extensions -> (
              match X509.Extension.find Subject_alt_name extensions with
              | Some (_, general_names) -> (
                  match X509.General_name.find DNS general_names with
                  | Some dns_names -> List.mem "nethsm.local" dns_names
                  | None -> false)
              | None -> false)
          | None -> false)
      | Error _ -> false)
  | _ -> false

let operator_keys_key_csr_pem_empty_san =
  "POST on /keys/keyID/csr.pem with empty subjectAltNames has no SAN extension"
  @? fun () ->
  match
    request ~meth:`POST ~headers:operator_headers
      ~body:(`String subject_empty_san) ~hsm_state:(hsm_with_key ())
      "/keys/keyID/csr.pem"
  with
  | _, Some (`OK, _, `String body, _) -> (
      match X509.Signing_request.decode_pem body with
      | Ok csr -> (
          let info = X509.Signing_request.info csr in
          match X509.Signing_request.Ext.find Extensions info.extensions with
          | Some extensions -> (
              match X509.Extension.find Subject_alt_name extensions with
              | Some _ -> false (* Should not have SAN extension *)
              | None -> true (* Correctly has no SAN extension *))
          | None -> true
          (* Correctly has no extensions at all *))
      | Error _ -> false)
  | _ -> false

let operator_keys_key_csr_pem_custom_san =
  "POST on /keys/keyID/csr.pem with custom subjectAltNames contains specified \
   names"
  @? fun () ->
  match
    request ~meth:`POST ~headers:operator_headers
      ~body:(`String subject_custom_san) ~hsm_state:(hsm_with_key ())
      "/keys/keyID/csr.pem"
  with
  | _, Some (`OK, _, `String body, _) -> (
      match X509.Signing_request.decode_pem body with
      | Ok csr -> (
          let info = X509.Signing_request.info csr in
          match X509.Signing_request.Ext.find Extensions info.extensions with
          | Some extensions -> (
              match X509.Extension.find Subject_alt_name extensions with
              | Some (_, general_names) -> (
                  match X509.General_name.find DNS general_names with
                  | Some dns_names ->
                      List.mem "test1.example.com" dns_names
                      && List.mem "test2.example.com" dns_names
                      && not (List.mem "nethsm.local" dns_names)
                      (* Should NOT contain commonName *)
                  | None -> false)
              | None -> false)
          | None -> false)
      | Error _ -> false)
  | _ -> false

let operator_keys_key_csr_pem_not_found =
  "POST on /keys/keyID/csr.pem fails (ID not found)" @? fun () ->
  match
    request ~meth:`POST ~headers:operator_headers ~body:(`String subject)
      ~hsm_state:(hsm_with_key ()) "/keys/keyID2/csr.pem"
  with
  | _, Some (`Not_found, _, _, _) -> true
  | _ -> false

let operator_keys_key_csr_pem_invalid_id =
  "POST on /keys/keyID/csr.pem fails (invalid ID)" @? fun () ->
  match
    request ~meth:`POST ~headers:operator_headers ~body:(`String subject)
      ~hsm_state:(hsm_with_key ()) "/keys//csr.pem"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let message = "Hi Alice! Please bring malacpörkölt for dinner!"

let encrypted_message =
  {|
WiugdWUSZAqia2lIJbPm1N3KHcnbZAyLklnNqKnlzDjvTR9UNgmlG2FC4jdnfvn9w9TUt5H9z7Z5
9jnWww+v9AQebiUpnps0RqwN87XDWCHhE9AdqWFnNjCA4NsoKXUFB4RhrRrBInqVKD0SFYSXVu4g
hufwzgzFoWeqJnQN6uE=
|}

let encrypted =
  Printf.sprintf {|{ mode: "PKCS1", encrypted: "%s"}|} encrypted_message

let operator_keys_key_decrypt =
  "POST on /keys/keyID/decrypt succeeds" @? fun () ->
  match
    request ~meth:`POST ~headers:operator_headers ~body:(`String encrypted)
      ~hsm_state:(hsm_with_key ()) "/keys/keyID/decrypt"
  with
  | _, Some (`OK, _, `String data, _) -> (
      match Yojson.Safe.from_string data with
      | `Assoc [ ("decrypted", `String decrypted) ] -> (
          match Base64.decode decrypted with
          | Error _ -> false
          | Ok decoded -> String.equal message decoded)
      | _ -> false)
  | _ -> false

let operator_keys_key_decrypt_fails =
  "POST on /keys/keyID/decrypt fails" @? fun () ->
  let hsm_state =
    hsm_with_key
      ~mechanisms:Keyfender.Json.(MS.singleton RSA_Signature_PKCS1)
      ()
  in
  match
    request ~meth:`POST ~headers:operator_headers ~body:(`String encrypted)
      ~hsm_state "/keys/keyID/decrypt"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let operator_keys_key_decrypt_fails_wrong_mech =
  "POST on /keys/keyID/decrypt fails (wrong mechanism)" @? fun () ->
  let hsm_state =
    hsm_with_key ~mechanisms:Keyfender.Json.(MS.singleton RSA_Decryption_RAW) ()
  in
  match
    request ~meth:`POST ~headers:operator_headers ~body:(`String encrypted)
      ~hsm_state "/keys/keyID/decrypt"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let operator_keys_key_decrypt_fails_invalid_id =
  "POST on /keys/keyID/decrypt fails (invalid ID)" @? fun () ->
  match
    request ~meth:`POST ~headers:operator_headers ~body:(`String encrypted)
      ~hsm_state:(hsm_with_key ()) "/keys//decrypt"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let operator_keys_key_decrypt_fails_not_found =
  "POST on /keys/keyID/decrypt fails (ID not found)" @? fun () ->
  match
    request ~meth:`POST ~headers:operator_headers ~body:(`String encrypted)
      ~hsm_state:(hsm_with_key ()) "/keys/keyID2/decrypt"
  with
  | _, Some (`Not_found, _, _, _) -> true
  | _ -> false

let sign_request =
  Printf.sprintf {|{ mode: "PKCS1", message: "%s"}|}
    (Base64.encode_string message)

let operator_keys_key_sign =
  "POST on /keys/keyID/sign succeeds" @? fun () ->
  let hsm_state =
    hsm_with_key
      ~mechanisms:Keyfender.Json.(MS.singleton RSA_Signature_PKCS1)
      ()
  in
  match
    request ~meth:`POST ~headers:operator_headers ~body:(`String sign_request)
      ~hsm_state "/keys/keyID/sign"
  with
  | _, Some (`OK, _, `String data, _) -> (
      match Yojson.Safe.from_string data with
      | `Assoc [ ("signature", `String signature) ] -> (
          match Base64.decode signature with
          | Error _ -> false
          | Ok decoded -> (
              let key = Mirage_crypto_pk.Rsa.pub_of_priv test_key in
              match Mirage_crypto_pk.Rsa.PKCS1.sig_decode ~key decoded with
              | Some msg -> String.equal msg message
              | None -> false))
      | _ -> false)
  | _ -> false

let operator_keys_key_sign_fails =
  "POST on /keys/keyID/sign fails" @? fun () ->
  let hsm_state = hsm_with_key () in
  match
    request ~meth:`POST ~headers:operator_headers ~body:(`String sign_request)
      ~hsm_state "/keys/keyID/sign"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let operator_keys_key_sign_fails_bad_data =
  "POST on /keys/keyID/sign fails (msg too short)" @? fun () ->
  let hsm_state =
    hsm_with_key
      ~mechanisms:Keyfender.Json.(MS.singleton RSA_Signature_PSS_SHA256)
      ()
  in
  let sign_request =
    {|{ mode: "PSS_SHA256", message: "nhrfotu32409ru0rgert45z54z099u23r03498uhtr=="}|}
  in
  match
    request ~meth:`POST ~headers:operator_headers ~body:(`String sign_request)
      ~hsm_state "/keys/keyID/sign"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let operator_keys_key_sign_fails_wrong_mech =
  "POST on /keys/keyID/sign fails (wrong mechanism)" @? fun () ->
  let mechanisms = Keyfender.Json.(MS.singleton RSA_Signature_PSS_MD5) in
  let hsm_state = hsm_with_key ~mechanisms () in
  match
    request ~meth:`POST ~headers:operator_headers ~body:(`String sign_request)
      ~hsm_state "/keys/keyID/sign"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let operator_keys_key_sign_fails_invalid_id =
  "POST on /keys/keyID/sign fails (invalid ID)" @? fun () ->
  let hsm_state =
    hsm_with_key
      ~mechanisms:Keyfender.Json.(MS.singleton RSA_Signature_PKCS1)
      ()
  in
  match
    request ~meth:`POST ~headers:operator_headers ~body:(`String sign_request)
      ~hsm_state "/keys//sign"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let operator_keys_key_sign_fails_not_found =
  "POST on /keys/keyID/sign fails (ID not found)" @? fun () ->
  let hsm_state =
    hsm_with_key
      ~mechanisms:Keyfender.Json.(MS.singleton RSA_Signature_PKCS1)
      ()
  in
  match
    request ~meth:`POST ~headers:operator_headers ~body:(`String sign_request)
      ~hsm_state "/keys/keyID2/sign"
  with
  | _, Some (`Not_found, _, _, _) -> true
  | _ -> false

let operator_keys_key_sign_and_decrypt =
  "POST on /keys/keyID/decrypt succeeds with sign and decrypt key" @? fun () ->
  let mechanisms =
    Keyfender.Json.(
      MS.add RSA_Decryption_PKCS1 (MS.singleton RSA_Signature_PKCS1))
  in
  let hsm_state = hsm_with_key ~mechanisms () in
  match
    request ~meth:`POST ~headers:operator_headers ~body:(`String encrypted)
      ~hsm_state "/keys/keyID/decrypt"
  with
  | _, Some (`OK, _, `String data, _) -> (
      match Yojson.Safe.from_string data with
      | `Assoc [ ("decrypted", `String decrypted) ] -> (
          match Base64.decode decrypted with
          | Error _ -> false
          | Ok decoded -> (
              String.equal message decoded
              &&
              match
                request ~meth:`POST ~headers:operator_headers
                  ~body:(`String sign_request) ~hsm_state "/keys/keyID/sign"
              with
              | _, Some (`OK, _, `String data, _) -> (
                  match Yojson.Safe.from_string data with
                  | `Assoc [ ("signature", `String signature) ] -> (
                      match Base64.decode signature with
                      | Error _ -> false
                      | Ok decoded -> (
                          let key = Mirage_crypto_pk.Rsa.pub_of_priv test_key in
                          match
                            Mirage_crypto_pk.Rsa.PKCS1.sig_decode ~key decoded
                          with
                          | Some msg -> String.equal msg message
                          | None -> false))
                  | _ -> false)
              | _ -> false))
      | _ -> false)
  | _ -> false

let ed25519_priv_pem =
  {|-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC
-----END PRIVATE KEY-----
|}

let hsm_with_ed25519_key () =
  let hsm_state = operational_mock () in
  Lwt_main.run
    ( Hsm.Key.add_pem hsm_state
        Keyfender.Json.(MS.singleton EdDSA_Signature)
        ~namespace:None ~id:"keyID" ed25519_priv_pem no_restrictions no_label
    >|= function
      | Ok () -> hsm_state
      | Error _ -> assert false )

let ed25519_priv =
  match X509.Private_key.decode_pem ed25519_priv_pem with
  | Ok (`ED25519 priv) -> priv
  | _ -> assert false

let ed25519_pub = Mirage_crypto_ec.Ed25519.pub_of_priv ed25519_priv

let operator_sign_ed25519_succeeds =
  "POST on /keys/keyID/sign succeeds with ed25519 sign key" @? fun () ->
  let hsm_state = hsm_with_ed25519_key () in
  let sign_request =
    Printf.sprintf {|{ mode: "EdDSA", message: "%s"}|}
      (Base64.encode_string message)
  in
  match
    request ~meth:`POST ~headers:operator_headers ~body:(`String sign_request)
      ~hsm_state "/keys/keyID/sign"
  with
  | _, Some (`OK, _, `String data, _) -> (
      match Yojson.Safe.from_string data with
      | `Assoc [ ("signature", `String signature) ] -> (
          match Base64.decode signature with
          | Error _ -> false
          | Ok signature ->
              Mirage_crypto_ec.Ed25519.verify ~key:ed25519_pub signature
                ~msg:message)
      | _ -> false)
  | _ -> false

let operator_sign_ed25519_fails =
  "POST on /keys/keyID/sign fails with ed25519 sign key (bad mode)" @? fun () ->
  let hsm_state = hsm_with_ed25519_key () in
  let sign_request =
    Printf.sprintf {|{ mode: "PKCS1", message: "%s"}|}
      (Base64.encode_string message)
  in
  match
    request ~meth:`POST ~headers:operator_headers ~body:(`String sign_request)
      ~hsm_state "/keys/keyID/sign"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let keys_key_get_ed25519 =
  "GET on /keys/keyID succeeds with ED25519 key" @? fun () ->
  match
    request ~headers:admin_headers ~hsm_state:(hsm_with_ed25519_key ())
      "/keys/keyID"
  with
  | _, Some (`OK, _, _, _) -> true
  | _ -> false

let ed25519_json =
  let b64 =
    Base64.encode_string (Mirage_crypto_ec.Ed25519.priv_to_octets ed25519_priv)
  in
  Printf.sprintf
    {| { mechanisms: [ "EdDSA_Signature" ], type: "Curve25519", private: { data: "%s" } } |}
    b64

let keys_key_put_ed25519 =
  "PUT on /keys/keyID succeeds with ED25519 key" @? fun () ->
  let expect = info "created (keyID)" in
  match
    admin_put_request ~expect ~body:(`String ed25519_json) "/keys/keyID"
  with
  | _, Some (`No_content, _, _, _) -> true
  | _ -> false

let operator_keys_key_public_pem_ed25519 =
  "GET on /keys/keyID/public.pem succeeds" @? fun () ->
  match
    request ~headers:operator_headers ~hsm_state:(hsm_with_ed25519_key ())
      "/keys/keyID/public.pem"
  with
  | _, Some (`OK, _, `String body, _) ->
      String.equal body (X509.Public_key.encode_pem (`ED25519 ed25519_pub))
  | _ -> false

let generic_key = "secretsecretsecretsecretsecretse"
let aes_message = "messagemessagemessagemessagemess"
let aes_cbc_iv = "iviviviviviviviv"
let aes_cbc_encrypted = "bx4qzXVP7jEUogLTcsaMcOOe1TZFS2zQTwebJNzTS90="

let add_generic state ~id ms key =
  let json_key =
    {
      Keyfender.Json.data = Base64.encode_string key;
      primeP = "";
      primeQ = "";
      publicExponent = "";
    }
  in
  match
    Lwt_main.run
      (Hsm.Key.add_json ~namespace:None ~id state ms Generic json_key
         no_restrictions no_label)
  with
  | Ok () -> ()
  | Error _ -> assert false

let hsm_with_generic_key () =
  let hsm_state = operational_mock () in
  add_generic hsm_state
    Keyfender.Json.(MS.of_list [ AES_Decryption_CBC; AES_Encryption_CBC ])
    ~id:"keyID" generic_key;
  hsm_state

let operator_decrypt_aes_cbc_succeeds =
  "POST on /keys/keyID/decrypt succeeds with AES CBC" @? fun () ->
  let hsm_state = hsm_with_generic_key () in
  let decrypt_request =
    Printf.sprintf {|{ mode: "AES_CBC", iv: "%s", encrypted: "%s"}|}
      (Base64.encode_string aes_cbc_iv)
      aes_cbc_encrypted
  in
  match
    request ~meth:`POST ~headers:operator_headers
      ~body:(`String decrypt_request) ~hsm_state "/keys/keyID/decrypt"
  with
  | _, Some (`OK, _, `String data, _) -> (
      match Yojson.Safe.from_string data with
      | `Assoc [ ("decrypted", `String decrypted) ] -> (
          match Base64.decode decrypted with
          | Error _ -> false
          | Ok m -> String.equal aes_message m)
      | _ -> false)
  | _ -> false

let operator_decrypt_aes_cbc_no_iv_fails =
  "POST on /keys/keyID/decrypt succeeds with AES CBC" @? fun () ->
  let hsm_state = hsm_with_generic_key () in
  let decrypt_request =
    Printf.sprintf {|{ mode: "AES_CBC", encrypted: "%s"}|} aes_cbc_encrypted
  in
  match
    request ~meth:`POST ~headers:operator_headers
      ~body:(`String decrypt_request) ~hsm_state "/keys/keyID/decrypt"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let operator_encrypt_aes_cbc_succeeds =
  "POST on /keys/keyID/decrypt succeeds with AES CBC" @? fun () ->
  let hsm_state = hsm_with_generic_key () in
  let encrypt_request =
    Printf.sprintf {|{ mode: "AES_CBC", iv: "%s", message: "%s"}|}
      (Base64.encode_string aes_cbc_iv)
      (Base64.encode_string aes_message)
  in
  Printf.eprintf "request: %s" encrypt_request;
  match
    request ~meth:`POST ~headers:operator_headers
      ~body:(`String encrypt_request) ~hsm_state "/keys/keyID/encrypt"
  with
  | _, Some (`OK, _, `String data, _) -> (
      Printf.eprintf "response: %s" data;
      match Yojson.Safe.from_string data with
      | `Assoc [ ("encrypted", `String encrypted); ("iv", `String iv) ] -> (
          match Base64.decode encrypted with
          | Error _ -> false
          | Ok _ ->
              String.equal aes_cbc_encrypted encrypted
              && String.equal iv (Base64.encode_string aes_cbc_iv))
      | _ -> false)
  | _ -> false

let operator_encrypt_aes_cbc_no_iv_succeeds =
  "POST on /keys/keyID/decrypt succeeds with AES CBC" @? fun () ->
  let hsm_state = hsm_with_generic_key () in
  let encrypt_request =
    Printf.sprintf {|{ mode: "AES_CBC", message: "%s"}|}
      (Base64.encode_string aes_message)
  in
  Printf.eprintf "request: %s" encrypt_request;
  match
    request ~meth:`POST ~headers:operator_headers
      ~body:(`String encrypt_request) ~hsm_state "/keys/keyID/encrypt"
  with
  | _, Some (`OK, _, `String data, _) -> (
      Printf.eprintf "response: %s" data;
      match Yojson.Safe.from_string data with
      | `Assoc [ ("encrypted", `String encrypted_b64); ("iv", `String iv) ] -> (
          match Base64.decode encrypted_b64 with
          | Error _ -> false
          | Ok encrypted ->
              let iv = Base64.decode_exn iv in
              let key = Mirage_crypto.AES.CBC.of_secret generic_key in
              let m = Mirage_crypto.AES.CBC.decrypt ~key ~iv encrypted in
              String.equal m aes_message)
      | _ -> false)
  | _ -> false

let of_hex h =
  String.init
    (String.length h / 2)
    (fun i -> Char.chr (int_of_string ("0x" ^ String.sub h (2 * i) 2)))

(* Test Case 3 of McGrew & Viega, "The Galois/Counter Mode of Operation" *)
let gcm_kat_key = of_hex "feffe9928665731c6d6a8f9467308308"
let gcm_kat_iv = of_hex "cafebabefacedbaddecaf888"

let gcm_kat_plain =
  of_hex
    "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255"

let gcm_kat_cipher_and_tag =
  of_hex
    "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f59854d5c2af327cd64a62cf35abd2ba6fab4"

let hsm_with_gcm_key () =
  let hsm_state = operational_mock () in
  add_generic hsm_state
    Keyfender.Json.(MS.of_list [ AES_Decryption_GCM; AES_Encryption_GCM ])
    ~id:"keyID" gcm_kat_key;
  hsm_state

let json_field name body =
  Yojson.Safe.from_string body
  |> Yojson.Safe.Util.member name
  |> Yojson.Safe.Util.to_string |> Base64.decode_exn

let operator_decrypt_aes_gcm_kat_succeeds =
  Alcotest.test_case
    "POST on /keys/keyID/decrypt succeeds with AES GCM test vector" `Quick
    (fun () ->
      let decrypt_request =
        Printf.sprintf {|{ mode: "AES_GCM", iv: "%s", encrypted: "%s"}|}
          (Base64.encode_string gcm_kat_iv)
          (Base64.encode_string gcm_kat_cipher_and_tag)
      in
      request ~meth:`POST ~headers:operator_headers
        ~body:(`String decrypt_request) ~hsm_state:(hsm_with_gcm_key ())
        "/keys/keyID/decrypt"
      |> returns_string ~with_status:`OK
      |> json_field "decrypted"
      |> Alcotest.(check string "decrypted" gcm_kat_plain))

let operator_encrypt_aes_gcm_succeeds =
  Alcotest.test_case
    "POST on /keys/keyID/encrypt with AES GCM uses a fresh 12 byte IV" `Quick
    (fun () ->
      let hsm_state = hsm_with_gcm_key () in
      let encrypt () =
        let encrypt_request =
          Printf.sprintf {|{ mode: "AES_GCM", message: "%s"}|}
            (Base64.encode_string gcm_kat_plain)
        in
        let body =
          request ~meth:`POST ~headers:operator_headers
            ~body:(`String encrypt_request) ~hsm_state "/keys/keyID/encrypt"
          |> returns_string ~with_status:`OK
        in
        (json_field "encrypted" body, json_field "iv" body)
      in
      let encrypted, nonce = encrypt () in
      let _, nonce' = encrypt () in
      Alcotest.(check int "IV length" 12 (String.length nonce));
      Alcotest.(check (neg string) "IVs differ" nonce nonce');
      Alcotest.(
        check int "ciphertext + tag length"
          (String.length gcm_kat_plain + 16)
          (String.length encrypted));
      let key = Mirage_crypto.AES.GCM.of_secret gcm_kat_key in
      Alcotest.(
        check (option string) "decrypted by mirage-crypto" (Some gcm_kat_plain)
          (Mirage_crypto.AES.GCM.authenticate_decrypt ~key ~nonce encrypted)))

let operator_encrypt_aes_gcm_with_iv_fails =
  Alcotest.test_case
    "POST on /keys/keyID/encrypt with AES GCM rejects a given IV" `Quick
    (fun () ->
      let encrypt_request =
        Printf.sprintf {|{ mode: "AES_GCM", iv: "%s", message: "%s"}|}
          (Base64.encode_string gcm_kat_iv)
          (Base64.encode_string gcm_kat_plain)
      in
      request ~meth:`POST ~headers:operator_headers
        ~body:(`String encrypt_request) ~hsm_state:(hsm_with_gcm_key ())
        "/keys/keyID/encrypt"
      |> returns_string ~with_status:`Bad_request
      |> Alcotest.(
           check string "error message"
             {|{"message":"AES-GCM encrypt does not accept an IV, a random one is generated"}|}))

let operator_encrypt_aes_gcm_without_mechanism_fails =
  Alcotest.test_case
    "POST on /keys/keyID/encrypt with AES GCM fails for CBC-only key" `Quick
    (fun () ->
      let encrypt_request =
        Printf.sprintf {|{ mode: "AES_GCM", message: "%s"}|}
          (Base64.encode_string aes_message)
      in
      request ~meth:`POST ~headers:operator_headers
        ~body:(`String encrypt_request) ~hsm_state:(hsm_with_generic_key ())
        "/keys/keyID/encrypt"
      |> returns_string ~with_status:`Bad_request
      |> Alcotest.(
           check string "error message"
             {|{"message":"Key mechanisms do not allow requested encryption."}|}))

let keys_key_get_generic =
  "GET on /keys/keyID succeeds with Generic key" @? fun () ->
  match
    request ~headers:admin_headers ~hsm_state:(hsm_with_generic_key ())
      "/keys/keyID"
  with
  | _, Some (`OK, _, _, _) -> true
  | _ -> false

let generic_json =
  let b64 = Base64.encode_string generic_key in
  Printf.sprintf
    {| { mechanisms: [ "AES_Encryption_CBC" ], type: "Generic", private: { data: "%s" } } |}
    b64

let keys_key_put_generic =
  "PUT on /keys/keyID succeeds with Generic key" @? fun () ->
  let expect = info "created (keyID)" in
  match
    admin_put_request ~expect ~body:(`String generic_json) "/keys/keyID"
  with
  | _, Some (`No_content, _, _, _) -> true
  | _ -> false

let hsm_with_tags ?namespace () =
  let hsm_state = operational_mock () in
  let ms =
    Keyfender.Json.(MS.of_list [ RSA_Decryption_RAW; RSA_Signature_PKCS1 ])
  in
  let tags = Keyfender.Json.TagSet.singleton "berlin" in
  Lwt_main.run
    (Hsm.Key.generate ~namespace ~id:"keyID" hsm_state RSA ms ~length:1024
       { tags } no_label)
  |> Result.get_ok;
  hsm_state

let test_label = "testlabelπ/bar"

let hsm_with_labels ?namespace labels =
  let hsm_state = operational_mock () in
  let ms =
    Keyfender.Json.(MS.of_list [ RSA_Decryption_RAW; RSA_Signature_PKCS1 ])
  in
  let tags = Keyfender.Json.TagSet.empty in
  let labels =
    labels
    |> List.map @@ fun (k, v) ->
       (k, v |> Keyfender.Json.Label.of_string |> Result.get_ok)
  in
  let () =
    labels
    |> List.iter @@ fun (id, label) ->
       Lwt_main.run
         (Hsm.Key.generate ~namespace ~id hsm_state RSA ms ~length:1024 { tags }
            label)
       |> Result.get_ok
  in
  hsm_state

let hsm_with_label () = hsm_with_labels [ ("keyID", test_label) ]

let keys_key_get_with_restrictions =
  "GET on /keys/keyID with restrictions" @? fun () ->
  match
    request ~headers:admin_headers ~hsm_state:(hsm_with_tags ()) "/keys/keyID"
  with
  | _, Some (`OK, _, `String body, _) ->
      let open Yojson.Safe.Util in
      body |> Yojson.Safe.from_string |> member "restrictions" |> member "tags"
      |> convert_each to_string
      |> List.exists (String.equal "berlin")
  | _ -> false
  | exception Yojson.Safe.Util.Type_error _ -> false

let keys_key_label_put_no_label =
  Alcotest.test_case "PUT on /keys/keyID/label create succeeds" `Quick
  @@ fun () ->
  let hsm_state = operational_mock () in
  let generate_json =
    {|{ mechanisms: [ "RSA_Decryption_PKCS1" ], type: "RSA", length: 2048, id: "keyID" }|}
  in
  let label = {|{"label": "labeltest✓"}|} in
  let expect = info "created (keyID)" in
  request ~expect ~hsm_state ~meth:`POST ~headers:admin_headers
    ~body:(`String generate_json) "/keys/generate"
  |> returns_string ~with_status:`Created
  |> ignore;
  let expect = info "update (keyID): label is now 'labeltest\226\156\147'" in
  admin_put_request ~expect ~hsm_state ~body:(`String label) "/keys/keyID/label"
  |> returns_empty ~with_status:`No_content

let keys_key_label_put_label =
  Alcotest.test_case "PUT on /keys/keyID/label modify succeeds" `Slow
  @@ fun () ->
  let b = Buffer.create Keyfender.Json.Label.max_length_bytes in
  let hsm_state = hsm_with_label () in
  let flush () =
    let label_str = Buffer.contents b in
    Buffer.clear b;
    let label =
      { label = Keyfender.Json.Label.of_string label_str |> Result.get_ok }
      |> Keyfender.Json.label_req_to_yojson |> Yojson.Safe.to_string
    in
    let expect =
      info (Printf.sprintf "update (keyID): label is now '%s'" label_str)
    in
    admin_put_request ~expect ~hsm_state ~body:(`String label)
      "/keys/keyID/label"
    |> returns_empty ~with_status:`No_content
  in
  iter_valid_utf8 (fun c ->
      if c <> Uchar.of_char '"' && c <> Uchar.of_char '\\' then begin
        if
          Uchar.utf_8_byte_length c + Buffer.length b
          > Keyfender.Json.Label.max_length_bytes
        then flush ();
        Buffer.add_utf_8_uchar b c
      end);
  flush ()

let keys_key_label_put_label_namespaced_operator =
  Alcotest.test_case
    "PUT on namespaced /keys/keyIDn1o1t1/label succeeds only for admin" `Quick
  @@ fun () ->
  let hsm_state = operational_mock () in
  let tag1 = "tag1" in
  let tag2 = "tag2" in
  let namespace = "namespace1" in
  let key1 = "keyIDn1o1t1" in
  let key2 = "keyIDn1o1t2" in
  let open Lwt.Syntax in
  Lwt_main.run
    (let* _ =
       Hsm.User.add_tag hsm_state (user ~namespace "suboperator") ~tag:tag1
     in
     let ms =
       Keyfender.Json.(MS.of_list [ RSA_Decryption_RAW; RSA_Signature_PKCS1 ])
     in
     let* _ =
       Hsm.Key.generate ~namespace:(Some namespace) ~id:key1 hsm_state RSA ms
         ~length:1024
         { tags = Keyfender.Json.TagSet.singleton tag1 }
         no_label
     in
     let+ _ =
       Hsm.Key.generate ~namespace:(Some namespace) ~id:key2 hsm_state RSA ms
         ~length:1024
         { tags = Keyfender.Json.TagSet.singleton tag2 }
         no_label
     in
     ());
  let label_str = "label1" in
  let label =
    { label = Keyfender.Json.Label.of_string label_str |> Result.get_ok }
    |> Keyfender.Json.label_req_to_yojson |> Yojson.Safe.to_string
  in
  let expect =
    info (Printf.sprintf "update (%s): label is now '%s'" key2 label_str)
  in
  request ~expect ~meth:`PUT ~hsm_state ~headers:subadmin_headers
    ~body:(`String label)
    (Printf.sprintf "/keys/%s/label" key2)
  |> returns_empty ~with_status:`No_content;
  request ~meth:`PUT ~hsm_state ~headers:suboperator_headers
    ~body:(`String label)
    (Printf.sprintf "/keys/%s/label" key1)
  |> returns_empty ~with_status:`Forbidden;
  request ~meth:`PUT ~hsm_state ~headers:suboperator2_headers
    ~body:(`String label)
    (Printf.sprintf "/keys/%s/label" key1)
  |> returns_empty ~with_status:`Forbidden;
  request ~meth:`PUT ~hsm_state ~headers:suboperator_headers
    ~body:(`String label)
    (Printf.sprintf "/keys/%s/label" key2)
  |> returns_empty ~with_status:`Forbidden

let keys_key_label_delete =
  Alcotest.test_case "DELETE on /keys/keyID/label succeeds" `Quick @@ fun () ->
  let expect = info "update (keyID): label is now ''" in
  request ~expect ~headers:admin_headers ~meth:`DELETE
    ~hsm_state:(hsm_with_label ()) "/keys/keyID/label"
  |> returns_empty ~with_status:`No_content
  |> ignore

let keys_key_restrictions_tags_put =
  "PUT on /keys/keyID/restrictions/tags/frankfurt succeeds" @? fun () ->
  let expect = info "update (keyID): added tag \"frankfurt\"" in
  match
    admin_put_request ~expect ~hsm_state:(hsm_with_tags ())
      "/keys/keyID/restrictions/tags/frankfurt"
  with
  | _, Some (`No_content, _, _, _) -> true
  | _ -> false

let keys_key_restrictions_tags_delete =
  "DELETE on /keys/keyID/restrictions/tags/berlin succeeds" @? fun () ->
  let expect = info "update (keyID): removed tag \"berlin\"" in
  match
    request ~expect ~headers:admin_headers ~hsm_state:(hsm_with_tags ())
      ~meth:`DELETE "/keys/keyID/restrictions/tags/berlin"
  with
  | _, Some (`No_content, _, _, _) -> true
  | _ -> false

let keys_key_restrictions_tags_delete_namespace =
  Alcotest.test_case "deleting a tag for a key in a namespace works" `Quick
  @@ fun () ->
  let hsm_state = operational_mock () in
  let get_tags s =
    let fail () = Alcotest.fail "Invalid key object in JSON" in
    match Yojson.Safe.from_string s with
    | `Assoc key -> (
        match List.assoc "restrictions" key with
        | `Assoc restrictions -> (
            match List.assoc_opt "tags" restrictions with
            | Some (`List tags) ->
                List.map (function `String x -> x | _ -> fail ()) tags
            | _ -> [])
        | _ -> fail ())
    | _ -> fail ()
  in
  let generate_json =
    {|{ mechanisms: [ "RSA_Decryption_PKCS1" ], type: "RSA", length: 2048, id: "mykey" }|}
  in
  let expect = info "created (mykey)" in
  (match
     request ~expect ~meth:`POST ~hsm_state ~headers:subadmin_headers
       ~body:(`String generate_json) "/keys/generate"
   with
  | _, Some (`Created, _, _, _) -> ()
  | _ -> Alcotest.fail "generate key failed");
  let expect = info "update (mykey): added tag \"berlin\"" in
  (match
     request ~expect ~meth:`PUT ~hsm_state ~headers:subadmin_headers
       "/keys/mykey/restrictions/tags/berlin"
   with
  | _, Some (`No_content, _, _, _) -> ()
  | _ -> Alcotest.fail "adding a tag failed");
  (match
     request ~meth:`GET ~hsm_state ~headers:subadmin_headers "/keys/mykey"
   with
  | _, Some (`OK, _, `String body, _) ->
      let tags = get_tags body in
      Alcotest.(check (list string)) "key has tag berlin" tags [ "berlin" ]
  | _ -> Alcotest.fail "getting the key failed");
  let expect = info "update (mykey): removed tag \"berlin\"" in
  (match
     request ~expect ~meth:`DELETE ~hsm_state ~headers:subadmin_headers
       "/keys/mykey/restrictions/tags/berlin"
   with
  | _, Some (`No_content, _, _, _) -> ()
  | _ -> Alcotest.fail "removing a tag failed");
  match
    request ~meth:`GET ~hsm_state ~headers:subadmin_headers "/keys/mykey"
  with
  | _, Some (`OK, _, `String body, _) ->
      let tags = get_tags body in
      Alcotest.(check (list string)) "key has no tags" tags []
  | _ -> Alcotest.fail "getting the key failed"

let keys_key_restrictions_tags_sign_ok =
  "POST on /keys/keyID/sign with an user matching the tag succeeds" @? fun () ->
  match
    request ~headers:operator_headers ~hsm_state:(hsm_with_tags ()) ~meth:`POST
      ~body:(`String sign_request) "/keys/keyID/sign"
  with
  | _, Some (`OK, _, _, _) -> true
  | _ -> false

let keys_key_restrictions_tags_csr_ok =
  "POST on /keys/keyID/csr.pem with an user matching the tag succeeds"
  @? fun () ->
  match
    request ~headers:operator_headers ~hsm_state:(hsm_with_tags ()) ~meth:`POST
      ~body:(`String subject) "/keys/keyID/csr.pem"
  with
  | _, Some (`OK, _, _, _) -> true
  | _ -> false

let keys_key_restrictions_tags_csr_fail =
  "POST on /keys/keyID/csr.pem with an user that doesn't have the tag fails"
  @? fun () ->
  let hsm_state = hsm_with_tags () in
  Lwt_main.run (Hsm.User.remove_tag hsm_state (user "operator") ~tag:"berlin")
  |> Result.get_ok |> ignore;
  match
    request ~headers:operator_headers ~hsm_state ~meth:`POST
      ~body:(`String subject) "/keys/keyID/csr.pem"
  with
  | _, Some (`Forbidden, _, _, _) -> true
  | _ -> false

let keys_key_restrictions_tags_sign_fail =
  "POST on /keys/keyID/sign with an user that doesn't have the tag fails"
  @? fun () ->
  let hsm_state = hsm_with_tags () in
  Lwt_main.run (Hsm.User.remove_tag hsm_state (user "operator") ~tag:"berlin")
  |> Result.get_ok |> ignore;
  match
    request ~headers:operator_headers ~hsm_state ~meth:`POST
      ~body:(`String sign_request) "/keys/keyID/sign"
  with
  | _, Some (`Forbidden, _, _, _) -> true
  | _ -> false

type id_json = { id : string } [@@deriving of_yojson]
type id_list = id_json list [@@deriving of_yojson]

let keys_get_labels =
  Alcotest.test_case "GET on /keys?label= correctly filters keys" `Quick
  @@ fun () ->
  let hsm_state =
    hsm_with_labels
      [
        ("keyID", test_label);
        ("keyID2", test_label);
        ("unexpectedID", "unexpected");
      ]
  in
  let actual =
    request ~expect:"" ~hsm_state ~headers:admin_headers ~meth:`GET "/keys"
      ~query:[ ("label", [ test_label ]) ]
    |> returns_json id_list_of_yojson ~with_status:`OK
    |> List.map (fun { id } -> id)
  and expected = [ "keyID"; "keyID2" ] in
  Alcotest.V1.(check' (list string) ~msg:"id list" ~expected ~actual)

let keys_get_labels_prefix =
  Alcotest.test_case "GET on /keys?label= correctly filters keys" `Quick
  @@ fun () ->
  let hsm_state =
    hsm_with_labels
      [
        ("keyID", test_label);
        ("keyID2", "unexpected");
        ("keyID3", test_label);
        ("unexpectedID", "unexpected");
      ]
  in
  let actual =
    request ~expect:"" ~hsm_state ~headers:admin_headers ~meth:`GET "/keys"
      ~query:[ ("label", [ test_label ]) ]
    |> returns_json id_list_of_yojson ~with_status:`OK
    |> List.map (fun { id } -> id)
  and expected = [ "keyID"; "keyID3" ] in
  Alcotest.V1.(check' (list string) ~msg:"id list" ~expected ~actual)

let keys_get_labels_namespaced =
  Alcotest.test_case "GET on /keys?label= correctly filters keys in a namespace"
    `Quick
  @@ fun () ->
  let namespace = "namespace1" in
  let hsm_state =
    hsm_with_labels ~namespace
      [
        ("keyID", test_label);
        ("keyID2", test_label);
        ("unexpectedID", "unexpected");
      ]
  in
  let actual =
    request ~expect:"" ~hsm_state ~headers:suboperator_headers ~meth:`GET
      "/keys"
      ~query:[ ("label", [ test_label ]) ]
    |> returns_json id_list_of_yojson ~with_status:`OK
    |> List.map (fun { id } -> id)
  and expected = [ "keyID"; "keyID2" ] in
  Alcotest.V1.(check' (list string) ~msg:"id list" ~expected ~actual)

let keys_get_restrictions_filtered =
  Alcotest.test_case
    "GET on /keys?filter list is filtered by restrictions in a namespace" `Quick
  @@ fun () ->
  let hsm_state = hsm_with_tags () in
  (match
     request ~headers:operator_headers ~hsm_state "/keys"
       ~query:[ ("filter", []) ]
   with
  | _, Some (`OK, _, `String body, _) ->
      Alcotest.(check (neg string))
        "when operator has tag: list isn't empty" body "[]"
  | _ -> Alcotest.fail "when operator has tag: didn't return OK");
  Lwt_main.run (Hsm.User.remove_tag hsm_state (user "operator") ~tag:"berlin")
  |> Result.get_ok |> ignore;
  match
    request ~headers:operator_headers ~hsm_state "/keys"
      ~query:[ ("filter", []) ]
  with
  | _, Some (`OK, _, `String body, _) ->
      Alcotest.(check string)
        "when operator doesn't have tag: list is empty" body "[]"
  | _ -> Alcotest.fail "when operator doesn't have tag: didn't return OK"

let keys_get_restrictions_filtered_namespace =
  Alcotest.test_case
    "GET on /keys?filter list is filtered by restrictions in a namespace" `Quick
  @@ fun () ->
  let namespace = "namespace1" in
  let hsm_state = hsm_with_tags ~namespace () in
  let (_ : _ result) =
    Lwt_main.run
      (Hsm.User.add_tag hsm_state (user ~namespace "suboperator") ~tag:"berlin")
  in
  (match
     request ~headers:suboperator_headers ~hsm_state "/keys"
       ~query:[ ("filter", []) ]
   with
  | _, Some (`OK, _, `String body, _) ->
      Alcotest.(check (neg string))
        "when operator has tag: list isn't empty" body "[]"
  | _ -> Alcotest.fail "when operator has tag: didn't return OK");
  Lwt_main.run
    (Hsm.User.remove_tag hsm_state
       (user ~namespace "suboperator")
       ~tag:"berlin")
  |> Result.get_ok |> ignore;
  match
    request ~headers:suboperator_headers ~hsm_state "/keys"
      ~query:[ ("filter", []) ]
  with
  | _, Some (`OK, _, `String body, _) ->
      Alcotest.(check string)
        "when operator doesn't have tag: list is empty" body "[]"
  | _ -> Alcotest.fail "when operator doesn't have tag: didn't return OK"

let keys_get_restrictions_unfiltered =
  Alcotest.test_case "GET on /keys list is not filtered by restrictions" `Quick
  @@ fun () ->
  let hsm_state = hsm_with_tags () in
  (match request ~headers:operator_headers ~hsm_state "/keys" with
  | _, Some (`OK, _, `String body, _) ->
      Alcotest.(check (neg string))
        "when operator has tag: list isn't empty" body "[]"
  | _ -> Alcotest.fail "when operator has tag: didn't return OK");
  Lwt_main.run (Hsm.User.remove_tag hsm_state (user "operator") ~tag:"berlin")
  |> Result.get_ok |> ignore;
  match request ~headers:operator_headers ~hsm_state "/keys" with
  | _, Some (`OK, _, `String body, _) ->
      Alcotest.(check (neg string))
        "when operator doesn't have tag: list is also not empty" body "[]"
  | _ -> Alcotest.fail "when operator doesn't have tag: didn't return OK"

let keys_key_cert_get =
  "GET on /keys/keyID/cert succeeds" @? fun () ->
  let hsm_state = hsm_with_key () in
  let _ =
    Lwt_main.run
      (Hsm.Key.set_cert hsm_state ~namespace:None ~id:"keyID"
         ~content_type:"application/octet-stream" "data")
  in
  match request ~headers:operator_headers ~hsm_state "/keys/keyID/cert" with
  | _, Some (`OK, headers, `String data, _) -> (
      match Cohttp.Header.get headers "content-type" with
      | Some "application/octet-stream" -> String.equal data "data"
      | _ -> false)
  | _ -> false

let keys_key_cert_get_not_found =
  "GET on /keys/keyID/cert fails (ID not found)" @? fun () ->
  let hsm_state = hsm_with_key () in
  match request ~headers:operator_headers ~hsm_state "/keys/keyID2/cert" with
  | _, Some (`Not_found, _, _, _) -> true
  | _ -> false

let keys_key_cert_get_invalid_id =
  "GET on /keys/keyID/cert fails (invalid ID)" @? fun () ->
  let hsm_state = hsm_with_key () in
  match request ~headers:operator_headers ~hsm_state "/keys//cert" with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let keys_key_cert_get_accept_header =
  Alcotest.test_case
    "GET on /keys/keyID/cert with an Accept header works as expected" `Quick
  @@ fun () ->
  let hsm_state = hsm_with_key () in
  let _ =
    Lwt_main.run
      (Hsm.Key.set_cert hsm_state ~namespace:None ~id:"keyID"
         ~content_type:"application/octet-stream" "data")
  in
  let headers_with_accept accept =
    Header.add operator_headers "Accept" accept
  in
  Alcotest.(check bool)
    "application/octet-stream is OK" true
    (match
       request
         ~headers:(headers_with_accept "application/octet-stream")
         ~hsm_state "/keys/keyID/cert"
     with
    | _, Some (`OK, _, _, _) -> true
    | _ -> false);
  Alcotest.(check bool)
    "application/json fails" true
    (match
       request
         ~headers:(headers_with_accept "application/json")
         ~hsm_state "/keys/keyID/cert"
     with
    | _, Some (`Not_acceptable, _, _, _) -> true
    | _ -> false)

let keys_key_cert_put =
  "PUT on /keys/keyID/cert succeeds" @? fun () ->
  let hsm_state = hsm_with_key () in
  match
    admin_put_request ~content_type:"application/octet-stream"
      ~body:(`String "data") ~hsm_state "/keys/keyID/cert"
  with
  | _, Some (`Created, _, _, _) -> true
  | _ -> false

let keys_key_cert_put_fails =
  "PUT on /keys/keyID/cert fails (wrong content type)" @? fun () ->
  let hsm_state = hsm_with_key () in
  match
    admin_put_request ~content_type:"text/html" ~body:(`String "data")
      ~hsm_state "/keys/keyID/cert"
  with
  | _, Some (`Unsupported_media_type, _, _, _) -> true
  | _ -> false

let keys_key_cert_put_not_found =
  "PUT on /keys/keyID/cert fails (ID not found)" @? fun () ->
  let hsm_state = hsm_with_key () in
  match
    admin_put_request ~content_type:"application/octet-stream"
      ~body:(`String "data") ~hsm_state "/keys/keyID2/cert"
  with
  | _, Some (`Not_found, _, _, _) -> true
  | _ -> false

let keys_key_cert_put_invalid_id =
  "PUT on /keys/keyID/cert fails (invalid ID)" @? fun () ->
  let hsm_state = hsm_with_key () in
  match
    admin_put_request ~content_type:"application/octet-stream"
      ~body:(`String "data") ~hsm_state "/keys//cert"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let keys_key_cert_delete =
  "DELETE on /keys/keyID/cert succeeds" @? fun () ->
  let hsm_state = hsm_with_key () in
  let _ =
    Lwt_main.run
      (Hsm.Key.set_cert hsm_state ~namespace:None ~id:"keyID"
         ~content_type:"application/octet-stream" "data")
  in
  match
    request ~meth:`DELETE ~headers:admin_headers ~hsm_state "/keys/keyID/cert"
  with
  | _, Some (`No_content, _, _, _) -> true
  | _ -> false

let keys_key_cert_delete_not_found =
  "DELETE on /keys/keyID/cert fails (ID not found)" @? fun () ->
  let hsm_state = hsm_with_key () in
  match
    request ~meth:`DELETE ~headers:admin_headers ~hsm_state "/keys/keyID2/cert"
  with
  | _, Some (`Not_found, _, _, _) -> true
  | _ -> false

let keys_key_cert_delete_invalid_id =
  "DELETE on /keys/keyID/cert fails (invalid ID)" @? fun () ->
  let hsm_state = hsm_with_key () in
  match
    request ~meth:`DELETE ~headers:admin_headers ~hsm_state "/keys//cert"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

(* Move key tests *)
let move_request = {|{ "newId": "new_key_id" }|}
let empty_move_request = {|{ "newId": "" }|}
let conflicting_move_request = {|{ "newId": "keyID" }|}
let invalid_move_request = {|{ "newId": "küy" }|}

let keys_key_move_success =
  "POST on /keys/keyID/move succeeds" @? fun () ->
  let hsm_state = hsm_with_key () in
  let expect = info "moved (keyID) to (new_key_id)" in
  match
    admin_post_request ~expect ~body:(`String move_request) ~hsm_state
      "/keys/keyID/move"
  with
  | hsm_state, Some (`OK, _, `String body, _) -> (
      match Yojson.Safe.from_string body with
      | `Assoc [ ("id", `String new_id) ] when new_id = "new_key_id" -> (
          let expect = info "moved (new_key_id) to (keyID)" in
          match
            admin_post_request ~expect ~body:(`String conflicting_move_request)
              ~hsm_state "/keys/new_key_id/move"
          with
          | _, Some (`OK, _, `String _, _) -> true
          | _ -> false)
      | _ -> false)
  | _ -> false

let keys_key_move_not_found =
  "POST on /keys/nonexistent/move fails (key not found)" @? fun () ->
  let hsm_state = hsm_with_key () in
  match
    admin_post_request ~body:(`String move_request) ~hsm_state
      "/keys/nonexistent/move"
  with
  | _, Some (`Not_found, _, _, _) -> true
  | _ -> false

let keys_key_move_empty_id =
  "POST on /keys/keyID/move fails (empty new_id)" @? fun () ->
  let hsm_state = hsm_with_key () in
  match
    admin_post_request ~body:(`String empty_move_request) ~hsm_state
      "/keys/keyID/move"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let keys_key_move_conflict =
  "POST on /keys/keyID/move fails (new_id already exists)" @? fun () ->
  let hsm_state = hsm_with_key () in
  match
    admin_post_request ~body:(`String conflicting_move_request) ~hsm_state
      "/keys/keyID/move"
  with
  | _, Some (`Conflict, _, _, _) -> true
  | _ -> false

let keys_key_move_invalid_id =
  "POST on /keys/keyID/move fails (invalid ID)" @? fun () ->
  let hsm_state = hsm_with_key () in
  match
    admin_post_request ~body:(`String invalid_move_request) ~hsm_state
      "/keys/keyID/move"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let keys_key_move_invalid_json =
  "POST on /keys/keyID/move fails (invalid JSON)" @? fun () ->
  let hsm_state = hsm_with_key () in
  match
    admin_post_request ~body:(`String "{invalid json}") ~hsm_state
      "/keys/keyID/move"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let keys_key_move_forbidden =
  "POST on /keys/keyID/move fails (insufficient permissions)" @? fun () ->
  let hsm_state = hsm_with_key () in
  match
    request ~meth:`POST ~headers:operator_headers ~body:(`String move_request)
      ~hsm_state "/keys/keyID/move"
  with
  | _, Some (`Forbidden, _, _, _) -> true
  | _ -> false

let keys_key_version_get_fails =
  "GET on /keys/.version fails" @? fun () ->
  match
    request ~headers:admin_headers ~hsm_state:(hsm_with_key ()) "/keys/.version"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let keys_key_version_delete_fails =
  "DELETE on /keys/.version fails" @? fun () ->
  match
    request ~meth:`DELETE ~headers:admin_headers ~hsm_state:(hsm_with_key ())
      "/keys/.version"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let keys_key_version_cert_get_fails =
  "GET on /keys/.version/cert fails" @? fun () ->
  let hsm_state = hsm_with_key () in
  let _ =
    Lwt_main.run
      (Hsm.Key.set_cert hsm_state ~namespace:None ~id:".version"
         ~content_type:"application/octet-stream" "data")
  in
  match request ~headers:operator_headers ~hsm_state "/keys/.version/cert" with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let keys_key_version_cert_put_fails =
  "PUT on /keys/.version/cert fails" @? fun () ->
  let hsm_state = hsm_with_key () in
  match
    admin_put_request ~content_type:"application/octet-stream"
      ~body:(`String "data") ~hsm_state "/keys/.version/cert"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let keys_key_version_cert_delete_fails =
  "DELETE on /keys/.version/cert fails" @? fun () ->
  let hsm_state = hsm_with_key () in
  let _ =
    Lwt_main.run
      (Hsm.Key.set_cert hsm_state ~namespace:None ~id:".version"
         ~content_type:"application/octet-stream" "data")
  in
  match
    request ~meth:`DELETE ~headers:admin_headers ~hsm_state
      "/keys/.version/cert"
  with
  | _, Some (`Bad_request, _, _, _) -> true
  | _ -> false

let cluster_force_new_ok =
  Alcotest.test_case
    "a request for /cluster/force-new in the failed state produces 204" `Quick
  @@ fun () ->
  let hsm_state = failed_mock () in
  let headers = auth_header "unlock" "unlockPassphrase" in
  request ~meth:`POST ~headers ~hsm_state "/cluster/force-new"
  |> returns_empty ~with_status:`No_content

let cluster_force_new_unauthenticated_fails =
  Alcotest.test_case
    "a request for /cluster/force-new in the failed state produces 401 when \
     not authenticated"
    `Quick
  @@ fun () ->
  let hsm_state = failed_mock () in
  request ~meth:`POST ~hsm_state "/cluster/force-new"
  |> returns_empty ~with_status:`Unauthorized

let cluster_force_new_no_passphrase_ok =
  Alcotest.test_case
    "a request for /cluster/force-new in the failed state produces 204 with \
     the 'unlock' user and password if no unlock passphrase was ever set"
    `Quick
  @@ fun () ->
  let hsm_state = failed_mock ~provisioned:false () in
  request ~meth:`POST ~hsm_state "/cluster/force-new"
  |> returns_empty ~with_status:`Unauthorized;
  let headers = auth_header "unlock" "wrongPassphrase" in
  request ~meth:`POST ~headers ~hsm_state "/cluster/force-new"
  |> returns_empty ~with_status:`Unauthorized;
  Keyfender.Rate_limit.reset_all ();
  let headers = auth_header "unlock" "unlock" in
  request ~meth:`POST ~headers ~hsm_state "/cluster/force-new"
  |> returns_empty ~with_status:`No_content

(* boot (again) on an existing store, answering platform requests with [f] *)
let boot_with_mbox ~platform kv f =
  Lwt_main.run
    ( Hsm.boot ~platform software_update_key kv >|= fun (state, o, m) ->
      Lwt.async (fun () ->
          let rec go () =
            Lwt_mvar.take o >>= fun cb ->
            Lwt_mvar.put m (Ok (f cb)) >>= fun () -> go ()
          in
          go ());
      state )

let cluster_force_new_after_reboot_ok =
  Alcotest.test_case
    "after a reboot, a request for /cluster/force-new in the failed state \
     accepts the unlock passphrase stored on the platform"
    `Quick
  @@ fun () ->
  (* keep what is sent to S-Platform, merged like S-Platform does: absent
     fields keep their previous value *)
  let stored = ref Keyfender.Json.empty_local_conf in
  let record = function
    | Hsm.Set_local_config c ->
        let merge old upd = if Option.is_some upd then upd else old in
        stored :=
          {
            !stored with
            failed_unlock_salt =
              merge !stored.failed_unlock_salt c.failed_unlock_salt;
            failed_unlock_digest =
              merge !stored.failed_unlock_digest c.failed_unlock_digest;
          };
        Hsm.EmptyResult
    | cb -> mock_diagnose_failed cb
  in
  let kv, _ = operational_mock_with_mbox'' record in
  (* go through JSON like the wire protocol; S-Platform only keeps valid
     UTF-8 strings *)
  let wire =
    Keyfender.Json.local_conf_to_yojson !stored |> Yojson.Safe.to_string
  in
  Alcotest.(check bool)
    "wire format is ASCII" true
    (String.for_all (fun c -> Char.code c < 0x80) wire);
  let stored =
    match
      Yojson.Safe.from_string wire |> Keyfender.Json.local_conf_of_yojson
    with
    | Ok c -> c
    | Error e -> Alcotest.fail e
  in
  let platform =
    {
      platform with
      failedUnlockSalt = stored.failed_unlock_salt;
      failedUnlockDigest = stored.failed_unlock_digest;
    }
  in
  (* reboot on the same store *)
  let hsm_state = boot_with_mbox ~platform kv mock_diagnose_failed in
  inject_failure kv;
  (* failed attempts are rate limited per IP and user, across tests *)
  Keyfender.Rate_limit.reset_all ();
  let headers = auth_header "unlock" "wrongPassphrase" in
  request ~meth:`POST ~headers ~hsm_state "/cluster/force-new"
  |> returns_empty ~with_status:`Unauthorized;
  Keyfender.Rate_limit.reset_all ();
  let headers = auth_header "unlock" "unlockPassphrase" in
  request ~meth:`POST ~headers ~hsm_state "/cluster/force-new"
  |> returns_empty ~with_status:`No_content

let cluster_force_new_stale_digest_renewed =
  Alcotest.test_case
    "unlocking renews a stale failed-unlock digest, after which \
     /cluster/force-new accepts only the current unlock passphrase"
    `Quick
  @@ fun () ->
  let kv, _ = operational_mock_with_mbox'' mock_diagnose_failed in
  (* the digest of a previous unlock passphrase, e.g. from before a restore:
     its salt does not belong to the current unlock salt *)
  let salt = String.make Keyfender.Crypto.salt_len 's' in
  let platform =
    {
      platform with
      failedUnlockSalt = Some (Base64.encode_string salt);
      failedUnlockDigest =
        Some
          (Base64.encode_string
             (Keyfender.Crypto.failed_unlock_digest
                ~pass_key:
                  (Keyfender.Crypto.key_of_passphrase ~salt "oldPassphrase")));
    }
  in
  let pushes = ref 0 in
  let count_pushes = function
    | Hsm.Set_local_config c
      when Option.is_some c.Keyfender.Json.failed_unlock_digest ->
        incr pushes;
        Hsm.EmptyResult
    | cb -> mock_diagnose_failed cb
  in
  let hsm_state = boot_with_mbox ~platform kv count_pushes in
  let unlock () =
    match
      Lwt_main.run
        (Hsm.unlock_with_passphrase hsm_state ~passphrase:"unlockPassphrase")
    with
    | Ok () -> ()
    | Error (_, msg) -> Alcotest.fail msg
  in
  unlock ();
  Alcotest.(check int) "digest renewed at unlock" 1 !pushes;
  Hsm.lock hsm_state;
  unlock ();
  Alcotest.(check int) "digest kept at the next unlock" 1 !pushes;
  inject_failure kv;
  (* failed attempts are rate limited per IP and user, across tests *)
  Keyfender.Rate_limit.reset_all ();
  let headers = auth_header "unlock" "oldPassphrase" in
  request ~meth:`POST ~headers ~hsm_state "/cluster/force-new"
  |> returns_empty ~with_status:`Unauthorized;
  Keyfender.Rate_limit.reset_all ();
  let headers = auth_header "unlock" "unlockPassphrase" in
  request ~meth:`POST ~headers ~hsm_state "/cluster/force-new"
  |> returns_empty ~with_status:`No_content

let cluster_member_ops_not_etcd =
  Alcotest.test_case "/cluster/members are not implemented without etcd" `Quick
    (fun () ->
      let backup_body =
        {|{"newPassphrase" : "testtesttest", "currentPassphrase" : ""}|}
      in
      let hsm_state =
        admin_put_request ~hsm_state:(operational_mock ())
          ~body:(`String backup_body) "/config/backup-passphrase"
        |> returns_empty' ~with_status:`No_content
      in
      request ~hsm_state ~headers:admin_headers "/cluster/members"
      |> returns_string ~with_status:`OK
      |> Alcotest.(check string)
           "mock data"
           {|[{"id":"deadbeef","name":"mock","urls":[],"learner":false}]|};
      (* even when not implemented, we still check the JSON payload is
         well-formed first, and the cluster CA is installed *)
      request ~meth:`POST ~hsm_state ~headers:admin_headers "/cluster/members"
      |> returns_string ~with_status:`Bad_request
      |> Alcotest.(check string)
           "bad request" "{\"message\":\"Invalid JSON: Blank input data.\"}";
      let body = `String {|{"urls":["192.168.1.100"]}|} in
      request ~meth:`POST ~body ~hsm_state ~headers:admin_headers
        "/cluster/members"
      |> returns_string ~with_status:`Precondition_failed
      |> Alcotest.(check string)
           "no CA"
           "{\"message\":\"Please install a cluster CA before performing \
            cluster operations\"}")

let cluster_member_ops_admin_only =
  Alcotest.test_case "/cluster/members ops are admin-only" `Quick (fun () ->
      request ~hsm_state:(operational_mock ()) "/cluster/members"
      |> returns_empty ~with_status:`Unauthorized;
      request ~meth:`POST ~hsm_state:(operational_mock ()) "/cluster/members"
      |> returns_empty ~with_status:`Unauthorized)

let joiner_kit =
  "eyJiYWNrdXBfc2FsdCI6InhQdkNLU3pRcG0yZGtQU2dqbWhqRkE9PSIsInVubG9ja19zYWx0IjoiZCt4N0liNmxiNjRQMk1ZMWN5enRsMjNpQjdOblNybFpjL0kxTHNJOW01eENWQjNhR1c2QVdyRFc3N3c9IiwibG9ja2VkX2RvbWFpbl9rZXkiOiJENHlWTGVEdVNrWXowR0tYYVF6aGlSZE9vcDNHWGplMmVURnNxdHZMNThSeUhmNnZvYlpBTGtrSHdIdit6dnNmVUxkVTVXMXhsYVRpdUNXVUxVb0ZIbjRJZXB5cExQeXNKdXVXVjRwdWxxTlRtUFhuRnZKVHR3PT0ifQ=="

let join_req' members =
  Fmt.str
    {|{"members": %s, "joinerKit": "%s", "backupPassphrase":"testtesttest"}|}
    members joiner_kit

let join_req =
  join_req'
    {|[{"name": "", "urls": ["https://192.168.1.1:2380"]},
     {"name": "node2", "urls": ["https://192.168.1.2:2380", "https://[::1]:2380"]}]|}

let cluster_join =
  Alcotest.test_case "POST /cluster/join succeeds" `Quick (fun () ->
      let headers = admin_headers in
      (* create a self-signed CA and get the NetHSM CSR *)
      let log_cb (cb : Hsm.cb) =
        let () =
          match cb with
          | Join_cluster cfg -> Logs.info (fun f -> f "join-cluster (%s)" cfg)
          | Set_local_config _ -> Logs.info (fun f -> f "set-local-config")
          | Tls _ -> Logs.info (fun f -> f "tls")
          | Reboot -> Logs.info (fun f -> f "reboot")
          | _ -> Logs.info (fun f -> f "got another command")
        in
        Hsm.EmptyResult
      in
      let hsm_state, csr_pem =
        admin_post_request
          ~hsm_state:(operational_mock_with_mbox' log_cb)
          ~body:(`String subject) "/cluster/tls/csr.pem"
        |> returns_string' ~with_status:`OK
      in
      (* sign the CSR with our CA *)
      let csr = X509.Signing_request.decode_pem csr_pem |> Result.get_ok in
      let ca_sub, ca_key, ca = gen_ca () in
      let ca_pem = X509.Certificate.encode_pem ca in
      let new_cert = sign_csr ca_key ca_sub csr in
      let content_type = "application/x-pem-file" in
      let new_cert_pem = X509.Certificate.encode_pem new_cert in
      (* replace the NetHSM with that newly signed cert *)
      let hsm_state =
        request
          ~expect:
            (debug "caching config to the platform" ^ info "set-local-config")
          ~hsm_state ~meth:`PUT ~headers ~content_type
          ~body:(`String new_cert_pem) "/cluster/tls/cert.pem"
        |> returns_empty' ~with_status:`Created
      in
      (* now set the NetHSM CA *)
      let hsm_state =
        request
          ~expect:
            (debug "caching config to the platform" ^ info "set-local-config")
          ~hsm_state ~meth:`PUT ~headers ~content_type ~body:(`String ca_pem)
          "/cluster/tls/ca.pem"
        |> returns_empty' ~with_status:`Created
      in
      let expect =
        debug "caching config to the platform"
        ^ info "set-local-config"
        ^ warning "now erasing all data and joining cluster!"
        ^ info
            "join-cluster \
             (0000000000=https://192.168.1.1:2380,node2=https://192.168.1.2:2380,node2=https://[::1]:2380)"
        ^ info "Waiting for node promotion (exit learner mode)"
        ^ info "Node has been promoted, finishing join"
        ^ debug "restoring /local/0000000000/config/unlock-salt"
        ^ debug "restoring /local/0000000000/config/certificate"
        ^ debug "restoring /local/0000000000/config/private-key"
        ^ debug "restoring /local/0000000000/config/certificate-cluster"
        ^ debug "restoring /local/0000000000/config/private-key-cluster"
        ^ debug "restoring /local/0000000000/config/unattended-boot"
        ^ info "joining cluster OK! locking now"
      in
      (* finally, join *)
      admin_post_request ~expect ~hsm_state ~body:(`String join_req)
        "/cluster/join"
      |> returns_empty ~with_status:`No_content)

let cluster_join_fail_no_ca =
  Alcotest.test_case "POST /cluster/join fails when no CA is set" `Quick
    (fun () ->
      admin_post_request ~body:(`String join_req) "/cluster/join"
      |> returns_string ~with_status:`Precondition_failed
      |> Alcotest.(
           check string "error msg"
             "{\"message\":\"Please install a cluster CA before performing \
              cluster operations\"}"))

let cluster_join_fail_invalid =
  Alcotest.test_case "POST /cluster/join fails when payload is invalid" `Quick
    (fun () ->
      let dup_names_req =
        join_req'
          {|[{"name": "", "urls": ["https://192.168.1.1:2380"]},
           {"name": "", "urls": ["https://192.168.1.2:2380", "https://[::1]:2380"]}]|}
      in
      (admin_post_request ~body:(`String dup_names_req) "/cluster/join"
      |> returns_string ~with_status:`Bad_request
      |> Alcotest.(
           check string "error msg"
             "{\"message\":\"duplicate names for members\"}"));
      let dup_uris_req =
        join_req'
          {|[{"name": "", "urls": ["https://192.168.1.1:2380"]},
           {"name": "node2", "urls": ["https://192.168.1.1:2380/", "https://[::1]:2380"]}]|}
      in
      (admin_post_request ~body:(`String dup_uris_req) "/cluster/join"
      |> returns_string ~with_status:`Bad_request
      |> Alcotest.(
           check string "error msg" "{\"message\":\"duplicate member URLs\"}"));
      let wrong_port_req =
        join_req'
          {|[{"name": "", "urls": ["https://192.168.1.1:2381"]},
           {"name": "node2", "urls": ["https://192.168.1.2:2380", "https://[::1]:2380"]}]|}
      in
      (admin_post_request ~body:(`String wrong_port_req) "/cluster/join"
      |> returns_string ~with_status:`Bad_request
      |> Alcotest.(
           check string "error msg"
             "{\"message\":\"member URL must have explicit port 2380\"}"));
      let missing_scheme_req =
        join_req'
          {|[{"name": "", "urls": ["192.168.1.1:2380"]},
           {"name": "node2", "urls": ["https://192.168.1.2:2380", "https://[::1]:2380"]}]|}
      in
      (admin_post_request ~body:(`String missing_scheme_req) "/cluster/join"
      |> returns_string ~with_status:`Bad_request
      |> Alcotest.(
           check string "error msg"
             "{\"message\":\"member URL must start with https://\"}"));
      let whitespace_name_req =
        join_req'
          {|[{"name": "", "urls": ["https://192.168.1.1:2380"]},
           {"name": "node2 --flag", "urls": ["https://192.168.1.2:2380"]}]|}
      in
      (admin_post_request ~body:(`String whitespace_name_req) "/cluster/join"
      |> returns_string ~with_status:`Bad_request
      |> Alcotest.(
           check string "error msg"
             "{\"message\":\"member names and URLs must not contain \
              whitespace\"}"));
      let missing_empty_name_req =
        join_req'
          {|[{"name": "node1", "urls": ["https://192.168.1.1:2380"]},
           {"name": "node2", "urls": ["https://192.168.1.2:2380", "https://[::1]:2380"]}]|}
      in
      admin_post_request ~body:(`String missing_empty_name_req) "/cluster/join"
      |> returns_string ~with_status:`Bad_request
      |> Alcotest.(
           check string "error msg"
             "{\"message\":\"exactly one member (the new joiner) is expected \
              to have an empty name\"}"))

let rate_limit_for_unlock =
  let path = "/unlock" in
  "rate limit for unlock" @? fun () ->
  let body = `String {| { "passphrase" : "notUnlock1234" } |} in
  let hsm_state = locked_mock () in
  ignore (request ~meth:`POST ~body ~hsm_state path);
  (* returns Bad_request *)
  match request ~meth:`POST ~body ~hsm_state path with
  | _, Some (`Too_many_requests, _, _, _) -> true
  | _ -> false

let rate_limit_for_unlock2 =
  let path = "/unlock" in
  "rate limit for unlock" @? fun () ->
  let body = `String {| { "passphrase" : "notUnlock" } |} in
  let hsm_state = locked_mock () in
  ignore (request ~meth:`POST ~body ~hsm_state path);
  (* returns Bad_request *)
  match request ~meth:`POST ~body ~hsm_state path with
  | _, Some (`Too_many_requests, _, _, _) -> true
  | _ -> false

let localhost_v4 = Ipaddr.(V4 V4.localhost)

let rate_limit_for_get =
  let path = "/system/info" in
  "rate limit for get" @? fun () ->
  let hsm_state = operational_mock () in
  let headers = auth_header "notavaliduser" "no valid password" in
  let expect =
    warning
      "notavaliduser unauthenticated: Cannot find the key \
       /authentication/notavaliduser"
  in
  ignore (request ~expect ~hsm_state ~headers path);
  match request ~hsm_state ~headers path with
  | _, Some (`Too_many_requests, _, _, _) -> (
      match request ~hsm_state ~headers:admin_headers ~ip:localhost_v4 path with
      | _, Some (`OK, _, _, _) -> true
      | _ -> false)
  | _ -> false

let reset_rate_limit_after_successful_login =
  let path = "/system/info" in
  "rate limit is reset after successful login" @? fun () ->
  let hsm_state = operational_mock () in
  let headers = auth_header "admin" "no valid password" in
  (* one request left before the rate limit returns Too_many_requests *)
  (* reset the rate limit by a successful request *)
  match request ~hsm_state ~headers:admin_headers ~ip:localhost_v4 path with
  | _, Some (`OK, _, _, _) -> (
      (* test rate_limit requests again *)
      match request ~hsm_state ~headers ~ip:localhost_v4 path with
      | _, Some (`Unauthorized, _, _, _) -> (
          match request ~hsm_state ~headers ~ip:localhost_v4 path with
          | _, Some (`Too_many_requests, _, _, _) -> true
          | _ -> false)
      | _ -> false)
  | _ -> false

let reset_rate_limit_after_successful_login_2 =
  let path = "/system/info" in
  "rate limit is reset after successful login (i.e. two consecutive requests \
   are fine)"
  @? fun () ->
  let hsm_state = operational_mock () in
  match request ~hsm_state ~headers:admin_headers ~ip:localhost_v4 path with
  | _, Some (`OK, _, _, _) -> (
      match request ~hsm_state ~headers:admin_headers ~ip:localhost_v4 path with
      | _, Some (`OK, _, _, _) -> true
      | _ -> false)
  | _ -> false

let rate_limit_time_for_get =
  let path = "/system/info" in
  "rate limit time for get after a second" @? fun () ->
  let hsm_state = operational_mock () in
  let headers = auth_header "notavaliduser" "no valid password" in
  let expect =
    warning
      "notavaliduser unauthenticated: Cannot find the key \
       /authentication/notavaliduser"
  in
  ignore (request ~hsm_state ~expect ~headers path);
  match request ~hsm_state ~headers path with
  | _, Some (`Too_many_requests, _, _, _) -> (
      Mock_clock.one_second_later ();
      match request ~hsm_state ~expect ~headers path with
      | _, Some (`Unauthorized, _, _, _) -> true
      | _ -> false)
  | _ -> false

let rate_limit_time_for_unlock =
  let path = "/unlock" in
  "rate limit time for unlock" @? fun () ->
  let body = `String {| { "passphrase" : "notUnlock1234" } |} in
  let hsm_state = locked_mock () in
  ignore (request ~meth:`POST ~body ~hsm_state path);
  (* returns Forbidden *)
  match request ~meth:`POST ~body ~hsm_state path with
  | _, Some (`Too_many_requests, _, _, _) -> (
      Mock_clock.one_second_later ();
      match request ~meth:`POST ~body ~hsm_state path with
      | _, Some (`Forbidden, _, _, _) -> true
      | _ -> false)
  | _ -> false

let rate_limit_time_for_unlock2 =
  let path = "/unlock" in
  "rate limit time for unlock" @? fun () ->
  let body = `String {| { "passphrase" : "notUnlock" } |} in
  let hsm_state = locked_mock () in
  ignore (request ~meth:`POST ~body ~hsm_state path);
  (* returns Bad_request *)
  match request ~meth:`POST ~body ~hsm_state path with
  | _, Some (`Too_many_requests, _, _, _) -> (
      Mock_clock.one_second_later ();
      match request ~meth:`POST ~body ~hsm_state path with
      | _, Some (`Bad_request, _, _, _) -> true
      | _ -> false)
  | _ -> false

let auth_decode_invalid_base64 =
  "a request for /system/info with wrong base64 in user authentication returns \
   401"
  @? fun () ->
  let auth_header user pass =
    let base64 = "wrong" ^ Base64.encode_string (user ^ ":" ^ pass) in
    Header.init_with "authorization" ("Basic " ^ base64)
  in
  let expect =
    warning
      "is_authorized failed with message invalid base64 encoding: Wrong padding"
  in
  let admin_headers = auth_header "admin" "test1Passphrase" in
  match
    request ~expect ~hsm_state:(operational_mock ()) ~headers:admin_headers
      "/system/info"
  with
  | _hsm_state, Some (`Unauthorized, _, _, _) -> true
  | _ -> false

let rsa2048_priv_pem =
  {|-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEAx1CQY/rCAyoh2vJ6aNQi2W3jxx8yynoo1L433lhGcDtaPQaq
+jDlucORkb190MlqbBslXPGDyCUPq5c3GLV7u2dp5Xe2NsMQ23+ijqssKo290La9
Lvcmz34+StCB6HcoPXyw8vni4TZwmNwDTvaxBLXV/wg7s96cLu6+gexjSsgcXFkJ
zVF9PFi4ijyyxzhRLxWzVDwSXgtL7gcl/VXrnJwKepGBj7O9MT87M1fCLkrpnE2l
Z7XQ5wKFWWLVQScqLEn7NZYqyQAZ8lvKNt2uItSZuVCVvuuM9HjDdHuqprf0dDbP
o7IJuuaDv+1ehcxcW2pmbgjk6lnrlOSBga7klQIDAQABAoIBAQCtqJ81zUzvTu1S
hARtg6+dfCaC3sb1LbyXp+irnIQ60yvLkhy0gpgV47TYo56UpHlKGdjTA0cLwmbF
3anOqIlW/kKBAW3MhucQKEPtRGzl4ruotx9cZVD2ZotFyif18KQp9pOCEIFCMpmm
RcPIMB6J+Rir7XN/Q40XQ0LPlrPoearBW999Lc5zbg715F7cfctTEsOL3+RKncsx
Fj9XkbYXBVWpL5Six0eJAK/0yRSxHfAVfFs4RzRJokyBK6oDt+41U7saZkyOn3ER
Q9fm8b4MsxrOAiQ/yVCOPX7sGbVB+n6y5XNyWYYavERydM/h3DMon3OltqwlxKQn
EMm+rCR9AoGBAOOKVIoovynxEeNmhiCjx2bLr9jaHiJoKfLqB9CVbxw9lUkvE/3s
j4U/bNW8+AGqrDylSCmYa3dI8lYTtFb2VXUQF5CU7903mgxrYNl0zjfhk/cwk1Xa
ILNBku8ykfUiNcfMB8pdcK7OFdSZ32Hu9aEgyAACnbCFjSKvv9H4sY0bAoGBAOA+
eEoACKLrrEBt38lq/u7yyCfWc+PfCsK7Y34kTWp/njKElFAAbhaUKRuTZOfYWLn+
9Zd6S1/LztqG7RRCyQ4X3KPw9hwxo+M/KbRw3qXg+3N6IgmB4AqVAeqKjFtEGk18
fk94HTDjfP+VoQOzgAP+WEyU6iP4MX48fKYIcOAPAoGBAKUWTyHyUEgg5MalMvlp
epoFfG8MScLS6mSZEdRvJy9JKw/u/UVFJhgaHV+x/ApRhyd1D7dGI+pm3ZRANZ7G
mNgXNdGrjaBl3/nUym7bhWcb3lwBPVSTrxf/opizixxclsKAMMLNKp1ZXpNilKUc
V9Bw1UrUmw5gxzZ8ZuLz2fYzAoGAU8WipGp8z3hhgjRJzPImyNd0BMXtx2wUlgjx
MzeWoDmKvO6ghX6ToeW5sa6PnLlK9DkWQH+UVvZJkYOkX9RPTe+GIsyq9H9q7UM0
bk9YLfntlgdDXe/h5bIi5B7cLmAzv0zJ1yBVL2Vc1hJs83gEU/mZvQpIqiVXQASS
wGgY2usCgYBNTWTUeE9Ua9rmG2SJk5mr6jCwAX9BHpl1cue+7mqKNtc+Ma98OmF8
6f5wf5MawPcuM8H/lFVgCfouD3u0AA6v39+t/qGJzv3Dr9MMTHYWOTUsMuf+JVOJ
g4nEL7yCJH4hBR0mqM/f6pnqgsQDE3c5nP4vQRmndFtMWk1dRHNqRg==
-----END RSA PRIVATE KEY-----|}

let rsa2048_pub =
  match X509.Private_key.decode_pem rsa2048_priv_pem with
  | Ok (`RSA k) -> Mirage_crypto_pk.Rsa.pub_of_priv k
  | _ -> assert false

let add_pem state ~id ms key =
  match
    Lwt_main.run
      (Hsm.Key.add_pem ~namespace:None ~id state ms key no_restrictions no_label)
  with
  | Ok () -> ()
  | Error _ -> assert false

module Oaep_md5 = Mirage_crypto_pk.Rsa.OAEP (Digestif.MD5)
module Oaep_sha1 = Mirage_crypto_pk.Rsa.OAEP (Digestif.SHA1)
module Oaep_sha224 = Mirage_crypto_pk.Rsa.OAEP (Digestif.SHA224)
module Oaep_sha256 = Mirage_crypto_pk.Rsa.OAEP (Digestif.SHA256)
module Oaep_sha384 = Mirage_crypto_pk.Rsa.OAEP (Digestif.SHA384)
module Oaep_sha512 = Mirage_crypto_pk.Rsa.OAEP (Digestif.SHA512)

let enc_test_data =
  "abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz0123456789abcd"

let crypto_rsa_decrypt () =
  let algos =
    Keyfender.Json.
      [
        ( 256,
          "fvIOfN3+AOt3wvaRVMT6+SjlYfyeqP/llAl93KBEPcmb4eoKKAhEhoPdL6NkCr26lFKL0QuPqHA1mS8jw9nVBHFoBhBwU2dlNfa7NNlSE2Ph/FwJVF7NAXtw4LXTECYL5aPBj1Svo8IfWUQXJVPNF1HA3Uw4jxDusFNbjvT0Xk7SsPJnLT1DAQlsoV9xWjonnd53LjuHjJ1BAvq/wYnjOjvsAZu7Zp730Kg4HuBAoj3FE3wlq3/ABxS13+lEuL2RT+tJEROAWVK6J/D7ya2kCVXY+9OhIQgndUS7KRO7LhW2uhbPKs2jG/sjNgSw5NM/d0S9fcUN5IPpiPaGOzy9cw==",
          RAW,
          "RAW" );
        ( 245,
          "s0bvjV8/3BJYdtYsAGtD3yCWeGXIxreSFi0Vsw3juMyxpDOcBCl6xMjJhnHuxhdJ+HqiKSRZkgOVab9JXUUIZpr4ja1U42kOo9Zs2MYLhMrBFdkiXli6/UjHWT93GlcxIavYMOblh16FOaKlZH5cZrzfiQTeqDLBnWgZxmtKnXaNaeAZ5L8y7lT1hldS7nz0+vOSHEeW1BfbJwAuijb/hv/tSta2+78gkuRQTXAfwcePi5D7PRaRc72keX0TzHGBQulN/JuxHR2m3trEgKb3SNsZW3zLLiAWxNQqYqgCe2xuiREnQYifAdMFGF9EeT23KBFh5I2mNknLLSppR2WRwA==",
          PKCS1,
          "PKCS1" );
        ( 222,
          "fG1U6k+ZwNKxSOlTG0oUp+uz9YqWh51et7YX6/0xMGxNJrg+fB4tIhayPVE4BKY1mp/3GPYeBwiYxAI5+hG2zdMC3Z2JioghSkVrI2Ne7dt+7x6PY3UIrgPW0prx8qfQu9WGkv1RYc4tUpoAboGGO14aumwwYstMzSpsPOlt+7RFmcV4MmsfiOU7p0n4p+Fvs9T6yaczVAjx6AQLpdGFKg3u834I8S38z9fJU8MnwcYJAUrgiUVcbP4qCtQZYFL9Sx9SqS+gm9nWiTgq3pPjgvBCsRtnX8Gozd4HlCERmFqyfjjMyni+OQE4MrGcvRKcwZrm+QQxNQuTKE14ldtLiQ==",
          OAEP_MD5,
          "OAEP_MD5" );
        ( 214,
          "wS+bLk7xSUIlVSPWIm8tWr/HTEKrcr7wwN5EG96s8BiFBh4/RbsNrpAp0kxHGMyPsXBREaqObYli9hxO/YsoCNcU5PG2b/VLBPgKGZ+t9gODXu/r0ANj/tdnTrgEy2+ukOdjE5y+wRZ3R0wwj0ZzWsKfBGhPtwwjXp6yjuEnwXprt4JdINI7IJG3/JUiP79qWCrupY6e9G/Raa9B2moFdyJwNrvu7siULIJ40yutzdG6yEs2s6bh8TQQz08i5X5YPlPq73hjvr71sEnRXMcjHZAJXgtofLiGv1d8YrF6O8SABM99Y0Pj1TYO/wGb4MjIjBsgnHm/Y7wXTe6Xb/gPGg==",
          OAEP_SHA1,
          "OAEP_SHA1" );
        ( 198,
          "PMXEPfP+oaIFAJvOklA5ZRUCeoUfJHOwj2V3Oh8SQww9affvW3G40jCOg1SLFh5CiFRk3QdU4sanuuQQUiHoYeV5L6iwm/HK/B7LrS6BRrYjk7KnQR/mVgPn6hLHpAtwRWYuaUJHZQawTZHrod4XVti2vO23Cn+4S9pXAJnoJIHsb8AQAlTn01QjOMd4AhxSsT5AKeG5GRWgP1sFaTnaGQ4KKVS3cJW+MGrC6boZGN/Tjr4x5efIVp5dMnNXAU3aXb0G9C4S/WNIwp8ayoNrbL3TD/WY8GW3ypQZ78+YYb8vbYyn/gQJdqqckx9YH/AgdIXeZGrCVOSmNDxj7hrisQ==",
          OAEP_SHA224,
          "OAEP_SHA224" );
        ( 190,
          "Fj0g5jxcZJMxQChCsw2QKVLK99VAVUOhB1XPOLatEh/2NXstdMNUVOT1MBqZ+jdm1T9VYitxhsa1qxjPkDG+mMWulp7BWNo9vBIAFJgCAantNUf4j3TWAms4QVYwBOwvgyhRBL4M9abC1KvEJWnMhzy2NFtHN4p0oOKgXC6LarUkX67o+Q2e62K2VtDONrBoOqWqaPQ0aphOvd9KM32cllC95gthBzg7MVUVcQbJSVXUvm8MIAttKxTmrw/vPIfmlkKIZenEkg8eYPk3cVuyuiwJyctqQCNFJbYtDqb0/hp72I3KfJFaZViLHS8/dEwqCxuUvkqmZZft1lDjzACHWA==",
          OAEP_SHA256,
          "OAEP_SHA256" );
        ( 158,
          "nnhUPjJxUxcv2obRvC6IouLauuXxUe9ihtLTd92OThlMOIQqPaBZFKiY0cWujVyEC1aYM1+kPDQL3g2VKGD4RndwnUy9uE9FapWNn52VZq1MMMDAa5gDYQ92H9dmE4UYnym46IieZPt0hX54csqS6elwepcZPXSpdhk9D0C4Xc0+m56B8JS2/bvoHzxWHwrfL5ALutN01yiMrYkXzSuiXjdwG76SWCOZpsoj6HcP+gTglOAGIm6M80ENQfMWjNWYdF2nHhzNX2e4oVU8Nhp3/2U7ATlb2xwdwp7viMjBm6ExoqsI0fkguqLrUJ7Y5rWNWK2JmL8WQYIlUmniOvc8MA==",
          OAEP_SHA384,
          "OAEP_SHA384" );
        ( 126,
          "CZah2t+0Gq63qOi1t5QkjyX0Ja+PVVshr7AGHj72yNnDKlQJsUIAl9QFvauuzirf1d83djBXaGz5wYEv4RQ/v/RqDFnl73SI5COiSlkxKp96V3nhRoT7B5a0IGegQJLHauAIpeOprGQMYfCOKliXz2s4dSOKosM7QpnACC6qc+AONcuDFfvsX9minQByrSqUHo+iQl780HMxtnCQnJMhZIv96Om8IfoxK7AzXU/tEtkoaStLiQeLsspfu9WOHO9kwQLVYV0KldYvFWZYeYrUmsqo4/FwngFUh8Rso5Bqwp3IpGdjY4uisfyovrg0rT/V+q4vPc7/LKnUaLxsI08Oxg==",
          OAEP_SHA512,
          "OAEP_SHA512" );
      ]
  in
  List.map
    (fun (idx, enc_data, dec_mode, txt) ->
      ("decryption with RSA " ^ txt ^ " succeeds") @? fun () ->
      let hsm = operational_mock () in
      let mechs =
        List.fold_right Keyfender.Json.MS.add
          [
            Keyfender.Json.RSA_Decryption_RAW;
            RSA_Decryption_PKCS1;
            RSA_Decryption_OAEP_MD5;
            RSA_Decryption_OAEP_SHA1;
            RSA_Decryption_OAEP_SHA224;
            RSA_Decryption_OAEP_SHA256;
            RSA_Decryption_OAEP_SHA384;
            RSA_Decryption_OAEP_SHA512;
          ]
          Keyfender.Json.MS.empty
      in
      add_pem hsm ~id:"test" mechs rsa2048_priv_pem;
      match
        Lwt_main.run
          (Hsm.Key.decrypt hsm ~namespace:None ~id:"test" ~iv:None
             ~user_nid:(user "operator") dec_mode enc_data)
      with
      | Ok data ->
          let b64_dec = Base64.decode_exn data in
          String.equal b64_dec (String.sub enc_test_data 0 idx)
      | Error _ -> false)
    algos

let sign_test_data = "hello"

let b64_and_hash h d =
  let (module H) = Digestif.module_of_hash' h in
  Base64.encode_exn H.(digest_string d |> to_raw_string)

let crypto_rsa_pkcs1_sign () =
  "signing with RSA PKCS1 succeeds" @? fun () ->
  let hsm = operational_mock () in
  add_pem hsm ~id:"test"
    Keyfender.Json.(MS.singleton RSA_Signature_PKCS1)
    rsa2048_priv_pem;
  let signature_hc =
    "iGIgswYW3f1hGYutuI6T/511p41aBF0gNV1N/MdqG1Wofaj8onUDJd/LD4h7s5s8wsXJ/EoH0zMck2XovWi3TLwCoghH3nL+Dv9b9fn6YMEnYOk4Uv0klFclwvLDmpiW+8An+7WPti2zlSkCkl2diwfA6N1hBRqKpnYYWCxMHxQOXCnXfDu1fxm6+MsUP8YZ5WUtVG6BV9lm+lzktHXBAkXmCYswtUbiol5NRbOH9P1PhG37UylT22ekszC8Ime5K2PSt5+WvlzM2Ry+peCMjSS7fMnsgasnkqLrTnZrZLMD7J6jG6I4Jxq+nPAgj9sXkJ+ozqllab+4mRIJEiaPOg=="
  in
  match
    Lwt_main.run
      (Hsm.Key.sign hsm ~namespace:None ~id:"test" ~user_nid:(user "operator")
         Keyfender.Json.PKCS1
         (b64_and_hash `SHA1 sign_test_data))
  with
  | Ok signature -> (
      assert (signature = signature_hc);
      let b64_dec = Base64.decode_exn signature in
      match Mirage_crypto_pk.Rsa.PKCS1.sig_decode ~key:rsa2048_pub b64_dec with
      | None -> false
      | Some raw ->
          String.equal raw
            Digestif.SHA1.(digest_string sign_test_data |> to_raw_string))
  | _ -> false

let crypto_rsa_pss_sign () =
  let algos =
    Keyfender.Json.
      [
        (`MD5, PSS_MD5, "PSS_MD5");
        (`SHA1, PSS_SHA1, "PSS_SHA1");
        (`SHA224, PSS_SHA224, "PSS_SHA224");
        (`SHA256, PSS_SHA256, "PSS_SHA256");
        (`SHA384, PSS_SHA384, "PSS_SHA384");
        (`SHA512, PSS_SHA512, "PSS_SHA512");
      ]
  in
  List.map
    (fun (hash, sign_mode, txt) ->
      ("signing with RSA " ^ txt ^ " succeeds") @? fun () ->
      let hsm = operational_mock () in
      let mechs =
        List.fold_right Keyfender.Json.MS.add
          [
            Keyfender.Json.RSA_Signature_PSS_MD5;
            RSA_Signature_PSS_SHA1;
            RSA_Signature_PSS_SHA224;
            RSA_Signature_PSS_SHA256;
            RSA_Signature_PSS_SHA384;
            RSA_Signature_PSS_SHA512;
          ]
          Keyfender.Json.MS.empty
      in
      add_pem hsm ~id:"test" mechs rsa2048_priv_pem;
      match
        Lwt_main.run
          (Hsm.Key.sign hsm ~namespace:None ~id:"test"
             ~user_nid:(user "operator") sign_mode
             (b64_and_hash hash sign_test_data))
      with
      | Ok signature -> (
          let b64_dec = Base64.decode_exn signature in
          match
            X509.Public_key.verify hash ~scheme:`RSA_PSS ~signature:b64_dec
              (`RSA rsa2048_pub) (`Message sign_test_data)
          with
          | Ok () -> true
          | Error _ -> false)
      | Error _ -> false)
    algos

let ed25519_priv_pem =
  {|-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIIHCCOimH9qZePG/EZcb3trtpCVUy92dmaBpU1gWY5r7
-----END PRIVATE KEY-----|}

let ed25519_pub =
  match X509.Private_key.decode_pem ed25519_priv_pem with
  | Ok k -> X509.Private_key.public k
  | _ -> assert false

let crypto_ed25519_sign () =
  "signing with ED25519 succeeds" @? fun () ->
  let hsm = operational_mock () in
  let mechs = Keyfender.Json.MS.singleton Keyfender.Json.EdDSA_Signature in
  add_pem hsm ~id:"test" mechs ed25519_priv_pem;
  match
    Lwt_main.run
      (Hsm.Key.sign hsm ~namespace:None ~id:"test" ~user_nid:(user "operator")
         Keyfender.Json.EdDSA
         (Base64.encode_exn sign_test_data))
  with
  | Ok signature -> (
      let exp_sig =
        "MXXfyOqswfWDcXAoE2zU2Cf2VW5GajdqZge8hh3is2uVcHW5bbewE/zlb9hvoUjAqSO7ObIm29D4Krb8CjlpCQ=="
      in
      assert (exp_sig = signature);
      let b64_dec = Base64.decode_exn signature in
      match
        X509.Public_key.verify `SHA512 ~scheme:`ED25519 ~signature:b64_dec
          ed25519_pub (`Message sign_test_data)
      with
      | Ok () -> true
      | Error _ -> false)
  | Error _ -> false

let crypto_ecdsa_sign () =
  let mechs = Keyfender.Json.MS.singleton Keyfender.Json.ECDSA_Signature in
  let seed = String.make 16 '\000' in
  let algos =
    [
      (`SHA256, X509.Private_key.generate ~seed `P256, "P256");
      (`SHA384, X509.Private_key.generate ~seed `P384, "P384");
      (`SHA512, X509.Private_key.generate ~seed `P521, "P521");
      (`SHA256, X509.Private_key.generate ~seed `P256K1, "P256K1");
      (`SHA256, X509.Private_key.generate ~seed `BrainpoolP256, "BrainpoolP256");
      (`SHA384, X509.Private_key.generate ~seed `BrainpoolP384, "BrainpoolP384");
      (`SHA512, X509.Private_key.generate ~seed `BrainpoolP512, "BrainpoolP512");
    ]
  in
  List.map
    (fun (hash, priv, txt) ->
      Alcotest.test_case
        ("signing with ECDSA " ^ txt ^ " succeeds")
        `Quick
        (fun () ->
          let hsm = operational_mock () in
          add_pem hsm ~id:"test" mechs (X509.Private_key.encode_pem priv);
          let pub = X509.Private_key.public priv in
          let signature =
            Lwt_main.run
              (Hsm.Key.sign hsm ~namespace:None ~id:"test"
                 ~user_nid:(user "operator") Keyfender.Json.ECDSA
                 (b64_and_hash hash sign_test_data))
            |> Result.map_error (fun (_, s) -> `Msg s)
            |> get_ok_result "sign"
          in
          let b64_dec = Base64.decode signature |> get_ok_result "base64" in
          X509.Public_key.verify hash ~scheme:`ECDSA ~signature:b64_dec pub
            (`Message sign_test_data)
          |> get_ok_result "verify"))
    algos

let crypto_bip340_sign () =
  let mechs = Keyfender.Json.MS.singleton Keyfender.Json.BIP340_Signature in
  let seed = String.make 16 '\000' in
  let g = Mirage_crypto_rng.(create ~seed (module Fortuna)) in
  let msg = Digestif.SHA256.(digest_string sign_test_data |> to_raw_string) in
  let priv, pub = Mirage_crypto_ec.P256k1.Dsa_bip340.generate ~g () in
  Alcotest.test_case "signing with BIP-340 succeeds" `Quick (fun () ->
      let hsm = operational_mock () in
      add_pem hsm ~id:"test" mechs (X509.Private_key.encode_pem (`P256K1 priv));
      let sig_b64 =
        Lwt_main.run
          (Hsm.Key.sign hsm ~namespace:None ~id:"test"
             ~user_nid:(user "operator") Keyfender.Json.BIP340
             (Base64.encode_exn msg))
        |> Result.map_error (fun (_, s) -> `Msg s)
        |> get_ok_result "sign"
      in
      let sig_bin = Base64.decode sig_b64 |> get_ok_result "base64" in
      Alcotest.(check int "BIP-340 sig length" 64 (String.length sig_bin));
      let sig_pair = String.(sub sig_bin 0 32, sub sig_bin 32 32) in
      if Mirage_crypto_ec.P256k1.Dsa_bip340.verify_bip340 ~key:pub sig_pair msg
      then ()
      else Alcotest.fail "verify")

let crypto_aes_cbc_encrypt () =
  let mechs = Keyfender.Json.MS.singleton Keyfender.Json.AES_Encryption_CBC in
  let sizes = [ 128; 192; 256 ] in
  List.map
    (fun size ->
      "encryption with AES-CBC succeeds" @? fun () ->
      let hsm = operational_mock () in
      let secret = Mirage_crypto_rng.generate (size / 8) in
      add_generic hsm ~id:"test" mechs secret;
      match
        Lwt_main.run
          (Hsm.Key.encrypt hsm ~namespace:None ~id:"test"
             ~user_nid:(user "operator") ~iv:None AES_CBC
             (Base64.encode_string aes_message))
      with
      | Ok (cipher_b64, Some iv_b64) ->
          let iv = Base64.decode_exn iv_b64 in
          let key = Mirage_crypto.AES.CBC.of_secret secret in
          let encrypted = Base64.decode_exn cipher_b64 in
          let m = Mirage_crypto.AES.CBC.decrypt ~key ~iv encrypted in
          String.equal m aes_message
      | Ok (_, None) | Error _ -> assert false)
    sizes

let crypto_aes_cbc_decrypt () =
  let mechs = Keyfender.Json.MS.singleton Keyfender.Json.AES_Decryption_CBC in
  let sizes = [ 128; 192; 256 ] in
  List.map
    (fun size ->
      "decryption with AES-CBC succeeds" @? fun () ->
      let hsm = operational_mock () in
      let secret = Mirage_crypto_rng.generate (size / 8) in
      add_generic hsm ~id:"test" mechs secret;
      let iv = Mirage_crypto_rng.generate Mirage_crypto.AES.CBC.block_size in
      let key = Mirage_crypto.AES.CBC.of_secret secret in
      let encrypted =
        Mirage_crypto.AES.CBC.encrypt ~key ~iv aes_message
        |> Base64.encode_string
      in
      let iv = Some (Base64.encode_string iv) in
      match
        Lwt_main.run
          (Hsm.Key.decrypt hsm ~namespace:None ~id:"test"
             ~user_nid:(user "operator") ~iv AES_CBC encrypted)
      with
      | Ok m -> String.equal m (Base64.encode_string aes_message)
      | Error _ -> assert false)
    sizes

let crypto_aes_gcm_roundtrip () =
  let mechs =
    Keyfender.Json.MS.of_list [ AES_Encryption_GCM; AES_Decryption_GCM ]
  in
  let sizes = [ 128; 192; 256 ] in
  let error =
    Alcotest.testable (fun ppf (_, msg) -> Fmt.string ppf msg) ( = )
  in
  List.map
    (fun size ->
      Alcotest.test_case
        (Printf.sprintf "AES-GCM-%d roundtrip, tampering detected" size) `Quick
        (fun () ->
          let hsm = operational_mock () in
          let secret = Mirage_crypto_rng.generate (size / 8) in
          add_generic hsm ~id:"test" mechs secret;
          let encrypt iv =
            Lwt_main.run
              (Hsm.Key.encrypt hsm ~namespace:None ~id:"test"
                 ~user_nid:(user "operator") ~iv AES_GCM
                 (Base64.encode_string aes_message))
          in
          let decrypt iv c =
            Lwt_main.run
              (Hsm.Key.decrypt hsm ~namespace:None ~id:"test"
                 ~user_nid:(user "operator") ~iv AES_GCM c)
          in
          let bad_request msg = Error (Hsm.Bad_request, msg) in
          Alcotest.(
            check
              (result (pair string (option string)) error)
              "user provided IV is rejected"
              (bad_request
                 "AES-GCM encrypt does not accept an IV, a random one is \
                  generated")
              (encrypt (Some (Base64.encode_string "nonceisgiven"))));
          let cipher_b64, iv =
            match encrypt None with
            | Ok (c, (Some _ as iv)) -> (c, iv)
            | Ok (_, None) -> Alcotest.fail "no IV returned"
            | Error (_, msg) -> Alcotest.failf "encrypt failed: %s" msg
          in
          let tampered =
            let c = Bytes.of_string (Base64.decode_exn cipher_b64) in
            Bytes.set c 0 (Char.chr (Char.code (Bytes.get c 0) lxor 1));
            Base64.encode_string (Bytes.to_string c)
          in
          let decrypted = Alcotest.(result string error) in
          Alcotest.check decrypted "decrypts"
            (Ok (Base64.encode_string aes_message))
            (decrypt iv cipher_b64);
          Alcotest.check decrypted "tampered ciphertext is rejected"
            (bad_request "Decryption failure")
            (decrypt iv tampered);
          Alcotest.check decrypted "missing IV is rejected"
            (bad_request "AES-GCM decrypt requires IV")
            (decrypt None cipher_b64)))
    sizes

let () =
  let open Alcotest in
  let tests =
    [
      (* the spaces trigger alcotest to do long line output*)
      ("/                                               ", [ empty ]);
      ("/health/alive", [ health_alive_ok ]);
      ( "/cluster/force-new",
        [
          cluster_force_new_ok;
          cluster_force_new_unauthenticated_fails;
          cluster_force_new_no_passphrase_ok;
          cluster_force_new_after_reboot_ok;
          cluster_force_new_stale_digest_renewed;
        ] );
      (* keep the tests using [failed_mock] here at the start: its health
         events go through a stream shared by all booted HSMs, and later in
         the run they leave HSMs of subsequent tests in Failed state *)
      ( "/system/factory-reset in failed state",
        [
          system_factory_reset_failed_ok;
          system_factory_reset_failed_no_passphrase_ok;
          system_factory_reset_failed_unauthenticated_fails;
        ] );
      ( "/health/diagnose",
        [
          health_diagnose_operational_ok;
          health_diagnose_operational_auth_required;
          health_diagnose_failed_unauth_ok;
          health_diagnose_failed_auth_ok;
        ] );
      ( "/health/ready",
        [ health_ready_ok; health_ready_error_precondition_failed ] );
      ("/health/state", [ health_state_ok ]);
      ("/random", [ random_ok; random_error_bad_length ]);
      ( "/provision",
        [
          provision_ok;
          provision_error_malformed_request;
          provision_error_precondition_failed;
        ] );
      ( "/system/info",
        [
          system_info_ok;
          system_info_error_authentication_required;
          system_info_error_precondition_failed;
          system_info_error_forbidden;
        ] );
      ("/system/reboot", [ system_reboot_ok; system_reboot_namespaced_fails ]);
      ( "/system/shutdown",
        [
          system_shutdown_ok;
          system_shutdown_namespaced_fails;
          system_shutdown_operational_requires_auth;
          system_shutdown_unprovisioned_no_auth;
          system_shutdown_locked_no_auth;
        ] );
      ( "/system/factory-reset",
        [ system_factory_reset_ok; system_factory_reset_namespaced_fails ] );
      ( "/system/update",
        [
          system_update_ok;
          system_update_namespaced_fails;
          system_update_signature_mismatch;
          system_update_too_much_data;
          system_update_too_few_data;
          system_update_invalid_data;
          system_update_platform_bad;
          system_update_version_downgrade;
        ] );
      ( "/system/commit-update",
        [
          system_update_commit_ok;
          system_update_commit_namespaced_fails;
          system_update_commit_fail;
          system_update_cancel_ok;
          system_update_cancel_namespaced_fails;
        ] );
      ("/system/update from binary file", [ system_update_from_file_ok ]);
      ("/system/update signing", [ sign_update_ok ]);
      ( "/system/backup",
        [
          system_backup_and_restore_ok;
          system_backup_and_restore_no_backuppassphrase_fails;
          boot_migrates_deprecated_time_offset;
          system_backup_and_restore_unattended;
          system_partial_restore_keeps_unattended;
          system_backup_and_restore_unattended_changed_devkey;
          system_backup_and_restore_unattended_changed_all;
          system_backup_and_restore_changed_devkey;
          system_backup_and_restore_changed_devkey_time_offset;
          system_backup_and_restore_changed_all_time_offset;
          system_backup_and_restore_changed_all;
          system_backup_and_restore_operational;
          system_backup_and_restore_operational_changed_devkey;
          system_backup_and_restore_operational_changed_all;
          system_backup_and_restore_operational_unattended;
          system_backup_and_restore_operational_ca_before;
          system_backup_and_restore_operational_changed_devkey_ca_before;
          system_backup_and_restore_operational_changed_devkey_unattended;
          system_backup_and_restore_operational_changed_all_unattended;
          system_backup_and_restore_operational_without_backuppassphrase;
          system_backup_post_accept_header;
          system_restore_v0_backup;
          system_restore_v0_backup_changed_devkey;
          system_restore_v0_backup_unattended;
          system_restore_v0_backup_unattended_changed_devkey;
          system_restore_v0_backup_operational;
          system_restore_v0_backup_operational_changed_devkey;
          system_restore_v0_backup_operational_unattended;
          system_restore_v0_backup_operational_unattended_changed_devkey;
        ] );
      ("/unlock", [ unlock_ok; unlock_failed; unlock_failed_two; unlock_twice ]);
      ("/lock", [ lock_ok; lock_failed; lock_nonroot_fails ]);
      ( "/config/unattended_boot",
        [ get_unattended_boot_ok; unattended_boot_succeeds ] );
      ( "/config/unlock-passphrase",
        [ change_unlock_passphrase; change_unlock_passphrase_empty ] );
      ("/config/tls/public.pem", [ get_config_tls_public_pem ]);
      ( "/config/tls/cert.pem",
        [
          get_config_tls_cert_pem;
          put_config_tls_cert_pem;
          put_config_tls_cert_pem_fail;
        ] );
      ( "/cluster/tls/ca.pem",
        [
          get_config_tls_cluster_ca_pem;
          put_config_tls_cluster_ca_pem_fail_invalid;
          put_config_tls_cluster_ca_pem_fail_not_signed;
          put_config_tls_cluster_ca_pem;
        ] );
      ( "/cluster/tls/csr",
        [
          post_cluster_tls_csr_pem_default_san;
          post_cluster_tls_csr_pem_invalid_san;
        ] );
      ("/cluster/tls/cert.pem", [ put_cluster_tls_cert_pem_san ]);
      ( "/config/tls/csr",
        [
          post_config_tls_csr_pem;
          post_config_tls_csr_pem2;
          post_config_tls_csr_pem_fails;
          post_config_tls_csr_pem_san;
          post_config_tls_csr_pem_empty_san;
          post_config_tls_csr_pem_custom_san;
        ] );
      ( "/config/tls/generate",
        [
          post_config_tls_generate;
          post_config_tls_generate_generic_key;
          post_config_tls_generate_bad_length;
        ] );
      ( "/cluster/tls/generate",
        [ post_cluster_tls_generate_caches_cluster_fields ] );
      ( "/config/network",
        [
          config_network_ok;
          config_network_set_ok;
          config_network_set_ipv6_ok;
          config_network_set_fail;
        ] );
      ( "/config/logging",
        [ config_logging_ok; config_logging_set_ok; config_logging_set_fail ] );
      ( "/config/time",
        [ config_time_ok; config_time_set_ok; config_time_set_fail ] );
      ("/config/ntp", [ config_ntp_ok; config_ntp_set_ok; config_ntp_set_fail ]);
      ( "/config/backup-passphrase",
        [ change_backup_passphrase; change_backup_passphrase_empty ] );
      ("invalid config version", [ invalid_config_version ]);
      ("config store with wrong device key", [ boot_device_key_change_fails ]);
      ("interrupted join", [ boot_interrupted_join_factory_reset ]);
      ("/namespaces", [ namespaces_get; namespaces_get_nuser; namespaces_seq ]);
      ( "/namespaces/namespace1",
        [
          namespaces_existing_delete;
          namespaces_existing_delete_keys;
          namespaces_existing_create;
        ] );
      ( "/namespaces/namespace3",
        [
          namespaces_new_create; namespaces_new_delete; namespaces_shared_prefix;
        ] );
      ( "/users",
        [ users_get; users_get_namespace; users_post; users_post_namespace ] );
      ( "/users/operator",
        [
          user_operator_add_empty_passphrase;
          user_operator_add_invalid_id;
          user_operator_add_invalid_id2;
          user_operator_add_invalid_id3;
          user_operator_add_valid_id_with_dash;
          user_operator_add_valid_id_with_underscore;
          user_operator_add_valid_id_with_dot;
          user_operator_add_invalid_id4;
          user_operator_add_invalid_id5;
          user_operator_add_invalid_id_starts_with_underscore;
          user_operator_add_invalid_id_starts_with_dash;
          user_operator_add_invalid_id_starts_with_dot;
          user_operator_add_root_root;
          user_operator_add_ns_root;
          user_operator_add_root_ns;
          user_operator_add_root_ns_existing;
          user_operator_add_ns_ns;
          user_operator_add_ns_ns_mismatch;
          users_post_ns_root;
          users_post_ns_ns;
          users_post_ns_ns_mismatch;
          users_post_root_invalid1;
          users_post_root_invalid2;
          users_post_root_invalid3;
          user_operator_delete_root_root;
          user_operator_delete_self;
          user_operator_delete_root_ns;
          user_operator_delete_ns_root;
          user_operator_delete_ns_ns;
          user_operator_delete_ns_ns_mismatch;
          user_operator_delete_not_found;
          user_operator_delete_invalid_id;
          user_operator_delete_fails;
          user_op_delete_fails;
          user_operator_get;
          user_operator_get_not_found;
          user_operator_get_invalid_id;
          user_operator_get_invalid_id2;
          user_operator_get_forbidden;
        ] );
      ( "/users/operator/tags",
        [
          user_operator_tags_get;
          user_operator_tags_get_invalid_id;
          user_operator_tags_put;
          user_operator_tags_put_twice;
          user_operator_tags_put_invalid_id;
          user_operator_tags_delete;
          user_operator_tags_delete_not_found;
        ] );
      ( "/users/backup/tags",
        [ user_backup_tags_get_not_operator; user_backup_tags_put_not_operator ]
      );
      ( "/users/.version",
        [ user_version_get_bad_request; user_version_delete_fails_invalid_id ]
      );
      ( "/users/admin/passphrase",
        [
          user_passphrase_post;
          user_passphrase_administrator_post;
          user_passphrase_post_fails_not_found;
          user_passphrase_post_fails_invalid_id;
        ] );
      ("/users/operator/passphrase", [ user_passphrase_operator_post ]);
      ( "/users/suboperator/passphrase",
        [
          user_passphrase_suboperator_post_root_ns;
          user_passphrase_suboperator_post_root_ns_existing;
          user_passphrase_suboperator_post_ns_root;
          user_passphrase_suboperator_post_ns_ns;
          user_passphrase_suboperator_post_ns_ns_mismatch;
        ] );
      ( "/keys",
        [
          keys_get;
          keys_get_namespace;
          keys_get_namespace_seq;
          keys_get_restrictions_filtered;
          keys_get_restrictions_filtered_namespace;
          keys_get_restrictions_unfiltered;
          keys_get_labels;
          keys_get_labels_prefix;
          keys_get_labels_namespaced;
          keys_post_json;
          keys_post_pem;
        ] );
      ( "/keys/generate",
        [
          keys_generate;
          keys_generate_invalid_id;
          keys_generate_valid_id_with_dash;
          keys_generate_valid_id_with_underscore;
          keys_generate_valid_id_with_dot;
          keys_generate_invalid_id_starts_with_underscore;
          keys_generate_invalid_id_starts_with_dash;
          keys_generate_invalid_id_starts_with_dot;
          keys_generate_invalid_id_utf8;
          keys_generate_invalid_id_length;
          keys_generate_invalid_mech;
          keys_generate_no_mech;
          keys_generate_ed25519;
          keys_generate_ed25519_explicit_keyid;
          keys_generate_ed25519_fail;
          keys_generate_generic;
          keys_generate_generic_fail;
          keys_generate_labels_ok_small;
          keys_generate_labels_ok;
          keys_generate_labels_fail;
        ] );
      ( "/keys/keyID",
        [
          keys_key_get;
          keys_key_get_not_found;
          keys_key_get_invalid_id;
          keys_key_get_invalid_id2;
          keys_key_put_json;
          keys_key_put_pem;
          keys_key_put_already_there;
          keys_key_put_invalid_id;
          keys_key_put_invalid_utf8_id;
          keys_key_delete;
          keys_key_delete_not_found;
          keys_key_delete_invalid_id;
          keys_key_get_ed25519;
          keys_key_put_ed25519;
          keys_key_get_generic;
          keys_key_put_generic;
          keys_key_get_with_restrictions;
          keys_key_glob;
          keys_key_glob_invalid;
          keys_key_glob_empty;
          keys_key_glob_ns;
        ] );
      ( "/keys/keyID/label",
        [
          keys_key_label_put_no_label;
          keys_key_label_put_label;
          keys_key_label_put_label_namespaced_operator;
          keys_key_label_delete;
        ] );
      ( "/keys/keyID/restrictions/tags",
        [
          keys_key_restrictions_tags_put;
          keys_key_restrictions_tags_delete;
          keys_key_restrictions_tags_delete_namespace;
          keys_key_restrictions_tags_sign_ok;
          keys_key_restrictions_tags_sign_fail;
          keys_key_restrictions_tags_csr_ok;
          keys_key_restrictions_tags_csr_fail;
        ] );
      ( "/keys/keyID/public.pem",
        [
          admin_keys_key_public_pem;
          operator_keys_key_public_pem;
          operator_keys_key_public_pem_not_found;
          operator_keys_key_public_pem_invalid_id;
          operator_keys_key_public_pem_ed25519;
        ] );
      ( "/keys/keyID/csr.pem",
        [
          admin_keys_key_csr_pem;
          operator_keys_key_csr_pem;
          operator_keys_key_csr_pem_common_name_only;
          operator_keys_key_csr_pem_no_common_name;
          operator_keys_key_csr_pem_san;
          operator_keys_key_csr_pem_empty_san;
          operator_keys_key_csr_pem_custom_san;
          operator_keys_key_csr_pem_not_found;
          operator_keys_key_csr_pem_invalid_id;
        ] );
      ( "/keys/keyID/decrypt",
        [
          operator_keys_key_decrypt;
          operator_keys_key_decrypt_fails;
          operator_keys_key_decrypt_fails_wrong_mech;
          operator_keys_key_decrypt_fails_invalid_id;
          operator_keys_key_decrypt_fails_not_found;
          operator_decrypt_aes_cbc_succeeds;
          operator_decrypt_aes_cbc_no_iv_fails;
          operator_encrypt_aes_cbc_succeeds;
          operator_encrypt_aes_cbc_no_iv_succeeds;
          operator_decrypt_aes_gcm_kat_succeeds;
          operator_encrypt_aes_gcm_succeeds;
          operator_encrypt_aes_gcm_with_iv_fails;
          operator_encrypt_aes_gcm_without_mechanism_fails;
        ] );
      ( "/keys/keyID/sign",
        [
          operator_keys_key_sign;
          operator_keys_key_sign_fails;
          operator_keys_key_sign_fails_bad_data;
          operator_keys_key_sign_fails_wrong_mech;
          operator_keys_key_sign_fails_invalid_id;
          operator_keys_key_sign_fails_not_found;
          operator_sign_ed25519_succeeds;
          operator_sign_ed25519_fails;
        ] );
      ("/keys/keyID/decrypt and /sign", [ operator_keys_key_sign_and_decrypt ]);
      ( "/keys/keyID/cert",
        [
          keys_key_cert_get;
          keys_key_cert_get_not_found;
          keys_key_cert_get_invalid_id;
          keys_key_cert_get_accept_header;
          keys_key_cert_put;
          keys_key_cert_put_fails;
          keys_key_cert_put_not_found;
          keys_key_cert_put_invalid_id;
          keys_key_cert_delete;
          keys_key_cert_delete_not_found;
          keys_key_cert_delete_invalid_id;
        ] );
      ( "/keys/keyID/move",
        [
          keys_key_move_success;
          keys_key_move_not_found;
          keys_key_move_empty_id;
          keys_key_move_conflict;
          keys_key_move_invalid_id;
          keys_key_move_invalid_json;
          keys_key_move_forbidden;
        ] );
      ( "/keys/version",
        [ keys_key_version_get_fails; keys_key_version_delete_fails ] );
      ( "/keys/version/cert",
        [
          keys_key_version_cert_get_fails;
          keys_key_version_cert_put_fails;
          keys_key_version_cert_delete_fails;
        ] );
      ( "/cluster/members",
        [ cluster_member_ops_not_etcd; cluster_member_ops_admin_only ] );
      ( "/cluster/join",
        [ cluster_join; cluster_join_fail_no_ca; cluster_join_fail_invalid ] );
      ( "rate limit",
        [
          rate_limit_for_get;
          reset_rate_limit_after_successful_login;
          reset_rate_limit_after_successful_login_2;
          rate_limit_for_unlock;
          rate_limit_for_unlock2;
          rate_limit_time_for_get;
          rate_limit_time_for_unlock;
          rate_limit_time_for_unlock2;
        ] );
      ("access.ml: decode auth", [ auth_decode_invalid_base64 ]);
      ("RSA decrypt", crypto_rsa_decrypt ());
      ("RSA PKCS1 sign", [ crypto_rsa_pkcs1_sign () ]);
      ("RSA PSS sign", crypto_rsa_pss_sign ());
      ("ED25519 sign", [ crypto_ed25519_sign () ]);
      ("ECDSA sign", crypto_ecdsa_sign ());
      ("BIP-340 sign", [ crypto_bip340_sign () ]);
      ("AES-CBC encrypt", crypto_aes_cbc_encrypt ());
      ("AES-CBC decrypt", crypto_aes_cbc_decrypt ());
      ("AES-GCM", crypto_aes_gcm_roundtrip ());
    ]
  in
  run ~argv:Sys.argv "dispatch" tests
