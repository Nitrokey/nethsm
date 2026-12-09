(* Copyright 2023 - 2023, Nitrokey GmbH
   SPDX-License-Identifier: EUPL-1.2
*)

type cert_chain = { cert : X509.Certificate.t; chain : X509.Certificate.t list }
type tls_kind = Config_store.tls_kind = API | Cluster

type server_cert = {
  mutable key : X509.Private_key.t;
  mutable public : cert_chain;
  kind : tls_kind;
}

let own_cert_of t : [< Tls.Config.own_cert ] =
  `Single (t.public.cert :: t.public.chain, t.key)

module type S = sig
  module Metrics : sig
    val http_status : Cohttp.Code.status_code -> unit
    val http_response_time : float -> unit
    val retrieve : unit -> (string * string) list
  end

  val now : unit -> Ptime.t

  type status_code =
    | Internal_server_error
    | Bad_request
    | Forbidden
    | Precondition_failed
    | Conflict
    | Too_many_requests
    | Not_found

  (* string is the body, which may contain error message *)
  type error = status_code * string

  val error_to_code : status_code -> int
  val pp_state : Json.state Fmt.t

  type cb_result = EmptyResult | DiagnoseResult of Json.diagnose_data

  type cb =
    | Log of Json.log
    | Network of Json.network
    | Tls of Tls.Config.own_cert
    | Shutdown
    | Reboot
    | Factory_reset
    | Update of int * string Lwt_stream.t
    | Commit_update
    | Join_cluster of string
    | Force_new_cluster
    | Set_local_config of Json.local_conf
    | Diagnose

  val cb_to_string : cb -> string

  type t

  val assert_equal :
    ?except_system_info:bool ->
    ?except_key_values:Mirage_kv.Key.t list ->
    ?except_keys:(Mirage_kv.Key.t * [ `Dictionary | `Value ]) list ->
    ?allow_more_keys:bool ->
    t ->
    t ->
    unit Lwt.t

  val info : t -> Json.info
  val state : t -> Json.state
  val lock : t -> unit
  val own_cert : t -> Tls.Config.own_cert
  val network_configuration : t -> Json.network Lwt.t
  val default_network_configuration : string -> Json.network

  val provision :
    t -> unlock:string -> admin:string -> Ptime.t -> (unit, error) result Lwt.t

  val unlock_with_passphrase :
    t -> passphrase:string -> (unit, error) result Lwt.t

  val random : int -> string
  val generate_id : unit -> string

  module Nid : sig
    type t = { namespace : string option; id : string }

    val separator : string
    val unsafe_of_string : string -> t
    val of_string : string -> (t, string) result
    val to_string : t -> string
    val namespace : t -> string option
    val id : t -> string
  end

  module Config : sig
    val change_unlock_passphrase :
      t ->
      new_passphrase:string ->
      current_passphrase:string ->
      (unit, error) result Lwt.t

    val unattended_boot : t -> (bool, error) result Lwt.t
    val set_unattended_boot : t -> bool -> (unit, error) result Lwt.t
    val unattended_boot_digest : t -> string option Lwt.t
    val tls_public_pem : t -> tls_kind -> string Lwt.t
    val tls_public_pem_digest : t -> tls_kind -> string option Lwt.t
    val tls_cert_pem : t -> tls_kind -> string Lwt.t
    val set_tls_cert_pem : t -> tls_kind -> string -> (unit, error) result Lwt.t
    val tls_cluster_ca : t -> string option Lwt.t
    val set_tls_cluster_ca : t -> string -> (unit, error) result Lwt.t
    val tls_cert_digest : t -> tls_kind -> string option Lwt.t

    val tls_csr_pem :
      t -> tls_kind -> Json.subject_req -> (string, error) result Lwt.t

    val tls_generate :
      t ->
      tls_kind ->
      X509.Key_type.t ->
      length:int ->
      (unit, error) result Lwt.t

    val network : t -> Json.network Lwt.t
    val set_network : t -> Json.network -> (unit, error) result Lwt.t
    val network_digest : t -> string option Lwt.t
    val log : t -> Json.log Lwt.t
    val set_log : t -> Json.log -> (unit, error) result Lwt.t
    val log_digest : t -> string option Lwt.t

    val change_backup_passphrase :
      t ->
      new_passphrase:string ->
      current_passphrase:string ->
      (unit, error) result Lwt.t

    val time : t -> Ptime.t Lwt.t
    val set_time : t -> Ptime.t -> (unit, error) result Lwt.t
    val ntp : t -> Json.ntp_config Lwt.t
    val set_ntp : t -> Json.ntp_config -> (unit, error) result Lwt.t
  end

  module System : sig
    val system_info : t -> Json.system_info
    val reboot : t -> unit Lwt.t
    val shutdown : t -> unit Lwt.t
    val factory_reset : t -> unit Lwt.t
    val update : t -> string Lwt_stream.t -> (string, error) result Lwt.t
    val commit_update : t -> (unit, error) result Lwt.t
    val cancel_update : t -> (unit, error) result
    val backup : t -> (string option -> unit) -> (unit, error) result Lwt.t
    val join_cluster : t -> Json.join_req -> (unit, error) result Lwt.t

    val restore :
      t -> string -> string Lwt_stream.t -> (unit, error) result Lwt.t
  end

  module User : sig
    module Info : sig
      type t

      val name : t -> string
      val role : t -> Json.role
      val tags : t -> Json.TagSet.t
    end

    val is_authenticated : t -> Nid.t -> passphrase:string -> bool Lwt.t
    val is_failed_authenticated : t -> Nid.t -> passphrase:string -> bool Lwt.t
    val is_authorized : t -> Nid.t -> Json.role -> bool Lwt.t
    val list : namespace:string option -> t -> (string list, error) result Lwt.t
    val exists : t -> Nid.t -> (bool, error) result Lwt.t
    val get : t -> Nid.t -> (Info.t, error) result Lwt.t

    val add :
      t ->
      Nid.t ->
      role:Json.role ->
      passphrase:string ->
      name:string ->
      (unit, error) result Lwt.t

    val remove : t -> Nid.t -> (unit, error) result Lwt.t

    val set_passphrase :
      t -> Nid.t -> passphrase:string -> (unit, error) result Lwt.t

    val add_tag : t -> Nid.t -> tag:string -> (bool, error) result Lwt.t
    val remove_tag : t -> Nid.t -> tag:string -> (bool, error) result Lwt.t
    val list_digest : t -> string option Lwt.t
    val digest : t -> Nid.t -> string option Lwt.t
  end

  module Key : sig
    val exists :
      namespace:string option -> t -> id:string -> (bool, error) result Lwt.t

    val list :
      ?with_prefix:string ->
      namespace:string option ->
      t ->
      filter_by_restrictions:bool ->
      search_label:Json.Label.t option ->
      user_nid:Nid.t ->
      (string list, error) result Lwt.t

    val add_json :
      namespace:string option ->
      id:string ->
      t ->
      Json.MS.t ->
      Json.key_type ->
      Json.private_key ->
      Json.restrictions ->
      Json.Label.t ->
      (unit, error) result Lwt.t

    val add_pem :
      namespace:string option ->
      id:string ->
      t ->
      Json.MS.t ->
      string ->
      Json.restrictions ->
      Json.Label.t ->
      (unit, error) result Lwt.t

    val generate :
      namespace:string option ->
      id:string ->
      t ->
      Json.key_type ->
      Json.MS.t ->
      length:int ->
      Json.restrictions ->
      Json.Label.t ->
      (unit, error) result Lwt.t

    val remove :
      namespace:string option -> t -> id:string -> (unit, error) result Lwt.t

    val move :
      namespace:string option ->
      t ->
      current_id:string ->
      new_id:string ->
      (unit, error) result Lwt.t

    val get_json :
      namespace:string option ->
      t ->
      id:string ->
      (Yojson.Safe.t, error) result Lwt.t

    val get_pem :
      namespace:string option -> t -> id:string -> (string, error) result Lwt.t

    val csr_pem :
      t ->
      namespace:string option ->
      id:string ->
      user_nid:Nid.t ->
      Json.subject_req ->
      (string, error) result Lwt.t

    val get_cert :
      namespace:string option ->
      t ->
      id:string ->
      ((string * string) option, error) result Lwt.t

    val set_cert :
      t ->
      namespace:string option ->
      id:string ->
      content_type:string ->
      string ->
      (unit, error) result Lwt.t

    val remove_cert :
      namespace:string option -> t -> id:string -> (unit, error) result Lwt.t

    val get_restrictions :
      namespace:string option ->
      t ->
      id:string ->
      (Json.restrictions, error) result Lwt.t

    val get_label :
      namespace:string option ->
      t ->
      id:string ->
      (Json.Label.t, error) result Lwt.t

    val set_label :
      namespace:string option ->
      t ->
      id:string ->
      user_nid:Nid.t ->
      label:Json.Label.t ->
      (bool, error) result Lwt.t

    val add_restriction_tags :
      namespace:string option ->
      t ->
      id:string ->
      tag:string ->
      (bool, error) result Lwt.t

    val remove_restriction_tags :
      namespace:string option ->
      t ->
      id:string ->
      tag:string ->
      (bool, error) result Lwt.t

    (* val encrypt : t -> id:string -> Json.encrypt_mode -> string -> (string, error) result Lwt.t *)

    val decrypt :
      t ->
      namespace:string option ->
      id:string ->
      user_nid:Nid.t ->
      iv:string option ->
      Json.decrypt_mode ->
      string ->
      (string, error) result Lwt.t

    val encrypt :
      t ->
      namespace:string option ->
      id:string ->
      user_nid:Nid.t ->
      iv:string option ->
      Json.encrypt_mode ->
      string ->
      (string * string option, error) result Lwt.t

    val sign :
      t ->
      namespace:string option ->
      id:string ->
      user_nid:Nid.t ->
      Json.sign_mode ->
      string ->
      (string, error) result Lwt.t

    val list_digest :
      namespace:string option ->
      t ->
      filter_by_restrictions:bool ->
      string option Lwt.t

    val digest :
      namespace:string option -> t -> id:string -> string option Lwt.t

    val remove_all_in_namespace :
      t -> namespace:string -> (unit, error) result Lwt.t
  end

  module Namespace : sig
    type id = string option

    val exists : t -> id -> (bool, error) result Lwt.t
    val create : t -> id -> (unit, error) result Lwt.t
    val list : t -> (string list, error) result Lwt.t
    val remove : t -> id -> (unit, error) result Lwt.t
  end

  module Cluster : sig
    type member = {
      id : int64;
      name : string;
      urls : string list;
      learner : bool;
    }

    val force_new : t -> (unit, error) result Lwt.t
    val member_list : t -> (member list, error) result Lwt.t
    val member_remove : id:int64 -> t -> (member list, error) result Lwt.t
    val member_exists : id:int64 -> t -> (bool, error) result Lwt.t

    val member_update :
      id:int64 -> urls:string list -> t -> (member list, error) result Lwt.t

    val member_promote : id:int64 -> t -> (member list, error) result Lwt.t

    val member_add :
      urls:string list -> t -> (Json.join_req, error) result Lwt.t

    val diagnose : t -> (Json.diagnose_data, error) result Lwt.t
  end
end

let ( let* ) = Lwt.bind
let ( let** ) = Lwt_result.bind

let to_hex str =
  let (`Hex hex) = Hex.of_string str in
  hex

let lwt_error_to_msg ~pp_error thing =
  let open Lwt.Infix in
  thing >|= fun x -> Rresult.R.error_to_msg ~pp_error x

let hsm_src = Logs.Src.create "hsm" ~doc:"HSM log"

module Log = (val Logs.src_log hsm_src : Logs.LOG)

let build_tag = String.trim [%blob "buildTag"]
let software_version = String.trim [%blob "softwareVersion"]

(* how long to keep retrying the etcd connection at boot before falling into
   Failed state; shortened by test builds (fast_testing) via [set_boot_timeout]
   so that etcd-less test cases don't pay the full delay. *)
let boot_timeout = ref (Duration.of_sec 30)
let set_boot_timeout t = boot_timeout := t

module Make (KV : Kv_ext.Platform) = struct
  module Metrics = struct
    let db = Hashtbl.create 13
    let retrieve () = Hashtbl.fold (fun k v acc -> (k, v) :: acc) db []
    let sample_interval = Duration.of_sec 1
    let started = Mirage_mtime.elapsed_ns ()
    let now () = Int64.sub (Mirage_mtime.elapsed_ns ()) started

    let uptime_src =
      let open Metrics in
      let doc = "Uptime" in
      let data () =
        let seconds = Duration.to_sec (now ()) in
        Data.v [ int "uptime" seconds ]
      in
      Src.v ~doc ~tags:Metrics.Tags.[] ~data "uptime"

    let log_src =
      let open Metrics in
      let doc = "Log message types" in
      let data () =
        let warns = Logs.warn_count () and errs = Logs.err_count () in
        Data.v [ int "log warnings" warns; int "log errors" errs ]
      in
      Src.v ~doc ~tags:Metrics.Tags.[] ~data "log msg type"

    let gc_src =
      let open Metrics in
      let doc = "Garbage collection" in
      let data () =
        let gc_stat = Gc.quick_stat () in
        let major_bytes = gc_stat.heap_words * 8 in
        Data.v
          [
            int "gc major bytes" major_bytes;
            int "gc major collections" gc_stat.major_collections;
            int "gc minor collections" gc_stat.minor_collections;
            int "gc compactions" gc_stat.compactions;
          ]
      in
      Src.v ~doc ~tags:Metrics.Tags.[] ~data "gc"

    let key_ops_src =
      let open Metrics in
      let doc = "Key operations" in
      let data (generate, sign, decrypt, encrypt) =
        Data.v
          [
            int "generate" generate;
            int "sign" sign;
            int "decrypt" decrypt;
            int "encrypt" encrypt;
          ]
      in
      Src.v ~doc ~tags:Metrics.Tags.[] ~data "key operations"

    let ops = ref (0, 0, 0, 0)

    let key_op op =
      let g, s, d, e = !ops in
      (match op with
      | `Generate -> ops := (g + 1, s, d, e)
      | `Sign -> ops := (g, s + 1, d, e)
      | `Decrypt -> ops := (g, s, d + 1, e)
      | `Encrypt -> ops := (g, s, d, e + 1));
      Metrics.add key_ops_src (fun t -> t) (fun m -> m !ops)

    let http_status = Hashtbl.create 7

    let http_status_src =
      let open Metrics in
      let doc = "HTTP status" in
      let data () =
        let codes =
          Hashtbl.fold
            (fun k v acc ->
              let key =
                let v = if k = 0 then "total" else string_of_int k in
                "http response " ^ v
              in
              uint key v :: acc)
            http_status []
        in
        Data.v codes
      in
      Src.v ~doc ~tags:Metrics.Tags.[] ~data "http status"

    let total_code = 0

    let http_status status =
      let code = Cohttp.Code.code_of_status status in
      let old_counter =
        match Hashtbl.find_opt http_status code with None -> 0 | Some x -> x
      in
      Hashtbl.replace http_status code (succ old_counter);
      let total =
        match Hashtbl.find_opt http_status total_code with
        | None -> 0
        | Some x -> x
      in
      Hashtbl.replace http_status total_code (succ total);
      Metrics.add http_status_src (fun t -> t) (fun m -> m ())

    let response_time = ref 0.0

    let http_response_time_src =
      let open Metrics in
      let doc = "HTTP response time" in
      let data () = Data.v [ float "http response time" !response_time ] in
      Src.v ~doc ~tags:Metrics.Tags.[] ~data "http response time"

    let http_response_time measured =
      if measured > 0. then (
        (* exponentially weighted moving average / exponential smoothed / holt linear*)
        response_time := (0.7 *. !response_time) +. (0.3 *. measured);
        Metrics.add http_response_time_src (fun t -> t) (fun m -> m ()))

    let writes = ref 0

    let write_src =
      let open Metrics in
      let doc = "KV writes" in
      let data () = Data.v [ int "kv write" !writes ] in
      Src.v ~doc ~tags:Metrics.Tags.[] ~data "KV writes"

    let write () =
      incr writes;
      Metrics.add write_src (fun t -> t) (fun m -> m ())

    let sample () =
      Metrics_lwt.periodically uptime_src;
      Metrics_lwt.periodically log_src;
      Metrics_lwt.periodically gc_src;
      let sleeper () = Mirage_sleep.ns sample_interval in
      Metrics_lwt.init_periodic ~gc:`None ~logs:false sleeper

    let set_mem_reporter () =
      let report ~tags ~data ~over _src k =
        let data_fields = Metrics.Data.fields data in
        let tag t = Fmt.to_to_string Metrics.pp_value t in
        let tags = List.map tag tags in
        let field f =
          ( String.concat "." (tags @ [ Fmt.to_to_string Metrics.pp_key f ]),
            Fmt.to_to_string Metrics.pp_value f )
        in
        let fields = List.map field in
        List.iter
          (fun (field_name, field_value) ->
            Hashtbl.replace db field_name field_value)
          (fields data_fields);
        over ();
        k ()
      in
      let at_exit () = () in
      Metrics.enable_all ();
      Metrics.set_reporter { Metrics.report; now; at_exit };
      sample ()
  end

  (* fatal is called on error conditions we do not expect (hardware failure,
     KV inconsistency). The message will appear on the serial console of the
     hardware.. *)
  let fatal prefix ~pp_error e =
    Log.err (fun m -> m "fatal in %s %a" prefix pp_error e);
    invalid_arg (Fmt.str "fatal in %s %a" prefix pp_error e)

  let lwt_error_fatal prefix ~pp_error thing =
    let open Lwt.Infix in
    thing >|= function Ok a -> Ok a | Error e -> fatal prefix ~pp_error e

  type status_code =
    | Internal_server_error
    | Bad_request
    | Forbidden
    | Precondition_failed
    | Conflict
    | Too_many_requests
    | Not_found

  (* string is the body, which may contain error message *)
  type error = status_code * string

  let error_to_code code =
    let status =
      match code with
      | Internal_server_error -> `Internal_server_error
      | Bad_request -> `Bad_request
      | Forbidden -> `Forbidden
      | Precondition_failed -> `Precondition_failed
      | Conflict -> `Conflict
      | Too_many_requests -> `Too_many_requests
      | Not_found -> `Not_found
    in
    Cohttp.Code.code_of_status status

  type operation = Write | Read | Unlock

  let internal_server_error operation context pp_err f =
    let open Lwt.Infix in
    f >|= function
    | Ok x -> Ok x
    | Error e ->
        let operation_message, error_message =
          match operation with
          | Write ->
              ( "writing to the key-value store",
                "Could not write to database. Check logs." )
          | Read ->
              ( "read from the key-value store",
                "Could not read from database. Check logs." )
          | Unlock ->
              ( "connecting to the key-value store",
                "Could not connect to database. Check logs." )
        in
        Log.err (fun m ->
            m "Error: %a while %s: %s." pp_err e operation_message context);
        Error (Internal_server_error, error_message)

  let pp_state ppf s =
    Fmt.string ppf
      (match s with
      | `Unprovisioned -> "unprovisioned"
      | `Operational -> "operational"
      | `Locked -> "locked"
      | `Failed -> "failed")
  [@@coverage off]

  type cb_result = EmptyResult | DiagnoseResult of Json.diagnose_data

  type cb =
    | Log of Json.log
    | Network of Json.network
    | Tls of Tls.Config.own_cert
    | Shutdown
    | Reboot
    | Factory_reset
    | Update of int * string Lwt_stream.t
    | Commit_update
    | Join_cluster of string
    | Force_new_cluster
    | Set_local_config of Json.local_conf
    | Diagnose

  let cb_to_string = function
    | Log l -> "LOG " ^ Yojson.Safe.to_string (Json.log_to_yojson l)
    | Network { ipv4; _ } ->
        let gw =
          match ipv4.gateway with
          | None -> "no"
          | Some ip -> Ipaddr.V4.to_string ip
        in
        "NETWORK " ^ Ipaddr.V4.Prefix.to_string ipv4.cidr ^ ", gateway: " ^ gw
    | Tls _ -> "TLS_CERTIFICATE"
    | Shutdown -> "SHUTDOWN"
    | Reboot -> "REBOOT"
    | Factory_reset -> "FACTORY-RESET"
    | Update _ -> "UPDATE"
    | Commit_update -> "COMMIT-UPDATE"
    | Join_cluster _ -> "JOIN-CLUSTER"
    | Force_new_cluster -> "FORCE-NEW-CLUSTER"
    | Set_local_config _ -> "SET-LOCAL-CONFIG"
    | Diagnose -> "DIAGNOSE"

  let version_of_string s =
    match Astring.String.cut ~sep:"." s with
    | None ->
        Error
          ( Bad_request,
            "Failed to parse version: no separator (.). A valid version would \
             be '4.2'." )
    | Some (major, minor) -> (
        try
          let ma = int_of_string major and mi = int_of_string minor in
          Ok (ma, mi)
        with Failure _ ->
          Error
            ( Bad_request,
              "Failed to parse version: Not a number. A valid version would be \
               '4.2'." ))

  let version_is_upgrade ~current ~update = fst current <= fst update

  module Nid = struct
    type t = { namespace : string option; id : string }

    let separator = "~"
    let namespace t = t.namespace
    let id t = t.id

    let pp fmt t =
      match t.namespace with
      | None -> Fmt.pf fmt "%s" t.id
      | Some n -> Fmt.pf fmt "%s%s%s" n separator t.id

    let unsafe_of_string s =
      match Astring.String.cut ~sep:separator s with
      | None -> { namespace = None; id = s }
      | Some (namespace, id) -> { namespace = Some namespace; id }

    let of_string s =
      let nid = unsafe_of_string s in
      match (Json.valid_namespace nid.namespace, Json.valid_id nid.id) with
      | Ok _, Ok _ -> Ok nid
      | Error e, _ | _, Error e -> Error e

    let to_string t =
      match t.namespace with None -> t.id | Some n -> n ^ separator ^ t.id
  end

  module Stores = struct
    module Config_store = Config_store.Make (KV)
    module Domain_key_store = Domain_key_store.Make (KV)
    module Encrypted_store = Encrypted_store.Make (KV)

    module User_info = struct
      type t = {
        name : string;
        salt : string;
        digest : string;
        role : Json.role;
        tags : Json.TagSet.t;
      }
      [@@deriving yojson]

      let name t = t.name
      let role t = t.role
      let tags t = t.tags
    end

    module User_store =
      Cached_store.Make (Json_store.Make (Encrypted_store) (User_info))

    module Key_info = struct
      (* how a key is persisted in the kv store. note that while mirage-crypto
         provides s-expression conversions, these have been removed from the
         trunk version -- it is also not safe to embed s-expressions into json.
         to avoid these issues, we use PKCS8 encoding as PEM (embedding DER in
         json is not safe as well)!
      *)
      type priv = X509 of X509.Private_key.t | Generic of string

      let pem_tag = "PEM"
      let raw_tag = "raw"

      let priv_to_yojson p =
        match p with
        | Generic s -> `Assoc [ (raw_tag, `String (Base64.encode_string s)) ]
        | X509 p ->
            `Assoc [ (pem_tag, `String (X509.Private_key.encode_pem p)) ]

      let priv_of_yojson = function
        | `Assoc [ (tag, `String data) ] when tag = raw_tag -> (
            match Base64.decode data with
            | Ok s -> Ok (Generic s)
            | Error (`Msg m) -> Error m)
        | `Assoc [ (tag, `String data) ] when tag = pem_tag -> (
            match X509.Private_key.decode_pem data with
            | Ok priv -> Ok (X509 priv)
            | Error (`Msg m) -> Error m)
        | _ -> Error "Expected { <format>: <data> } as private key"

      type t = {
        mechanisms : Json.MS.t;
        priv : priv;
        cert : (string * string) option;
        operations : int;
        restrictions : Json.restrictions;
        label : Json.Label.t; [@default Json.Label.empty]
      }
      [@@deriving yojson]
    end

    module Key_store =
      Cached_store.Make (Json_store.Make (Encrypted_store) (Key_info))

    module Namespace_info = struct
      type t = string [@@deriving yojson]
      (** Name of the namespace *)
    end

    module Namespace_store =
      Cached_store.Make (Json_store.Make (Encrypted_store) (Namespace_info))
  end

  open Stores

  type keys = {
    domain_key : string;
        (* needed when unlock passphrase changes and likely for unattended boot *)
    auth_store : User_store.t;
    key_store : Key_store.t;
    namespace_store : Namespace_store.t;
  }

  let equal_keys a b = Eqaf.equal a.domain_key b.domain_key

  type internal_state =
    | Unprovisioned
    | Operational of keys
    | Locked
    | Failed of internal_state option
  [@@deriving eq]

  let to_external_state = function
    | Unprovisioned -> `Unprovisioned
    | Operational _ -> `Operational
    | Locked -> `Locked
    | Failed _ -> `Failed

  type t = {
    mutable state : internal_state;
    mutable has_changes : string option;
    tls : server_cert;
    tls_cluster : server_cert;
    software_update_key : Mirage_crypto_pk.Rsa.pub;
    kv : KV.t;
    info : Json.info;
    system_info : Json.system_info;
    config_store : Config_store.t;
    mbox : cb Lwt_mvar.t;
    res_mbox : (cb_result, string) result Lwt_mvar.t;
    device_key : string;
    cache_settings : Cached_store.settings;
    default_net : string;
    mutable failed_unlock_salt : string option;
    mutable failed_unlock_digest : string option;
  }

  let tls_of t = function API -> t.tls | Cluster -> t.tls_cluster
  let state t = to_external_state t.state

  let lock t =
    KV.clear_watches t.kv;
    t.state <- Locked

  let assert_kv_equal ?(allow_more_keys = false) ?(except_key_values = [])
      ?(except_keys = []) a b =
    let open Lwt_result.Infix in
    let open Alcotest_engine.V1.Test in
    let module ChildSet = Set.Make (struct
      type t = Mirage_kv.Key.t * [ `Value | `Dictionary ]

      let compare = Stdlib.compare
    end) in
    let rec traverse root =
      let for_all (path, _) acc =
        acc >>= fun acc' ->
        traverse path >|= fun _ -> acc'
      in
      KV.exists a root >>= fun a_typ ->
      KV.exists b root >>= fun b_typ ->
      match (a_typ, b_typ) with
      | Some `Value, Some `Value
        when List.exists (Mirage_kv.Key.equal root) except_key_values ->
          Lwt_result.return ()
      | Some `Value, Some `Value ->
          KV.get a root >>= fun v ->
          KV.get b root >>= fun v' ->
          let s =
            Fmt.str "values for %a is the same in both stores" Mirage_kv.Key.pp
              root
          in
          Lwt_result.return (check string s v v')
      | Some `Dictionary, Some `Dictionary ->
          KV.list a root >>= fun l ->
          KV.list b root >>= fun l' ->
          let sl = ChildSet.of_list l in
          let sl' = ChildSet.of_list l' in
          let sl = ChildSet.(diff sl (of_list except_keys)) in
          let sl' = ChildSet.(diff sl' (of_list except_keys)) in
          (if allow_more_keys then (
             if not (ChildSet.subset sl sl') then
               let counter_example = ChildSet.(diff sl sl' |> choose) |> fst in
               failf
                 "children of key %a: lhs is not a subset of rhs (e.g. %a is \
                  only in lhs)"
                 Mirage_kv.Key.pp root Mirage_kv.Key.pp counter_example)
           else if not (ChildSet.equal sl sl') then
             let counter_example =
               ChildSet.(diff (union sl sl') (inter sl sl') |> choose) |> fst
             in
             failf "children of key %a are different (e.g. %a is not in both)"
               Mirage_kv.Key.pp root Mirage_kv.Key.pp counter_example);
          ChildSet.fold for_all sl (Lwt_result.return ())
      | _ ->
          Lwt_result.return
          @@ failf "key %a has different type in both stores" Mirage_kv.Key.pp
               root
    in
    let get_ok v =
      let open Lwt.Infix in
      v >|= function
      | Ok () -> ()
      | Error err -> failf "equality test has failed with: %a" KV.pp_error err
    in
    traverse Mirage_kv.Key.empty |> get_ok

  let assert_equal ?(except_system_info = false) ?except_key_values ?except_keys
      ?allow_more_keys a b =
    let open Lwt.Infix in
    let open Alcotest_engine.V1.Test in
    assert_kv_equal ?except_key_values ?except_keys ?allow_more_keys a.kv b.kv
    >|= fun () ->
    if not @@ equal_internal_state a.state b.state then
      fail "internal states differ";
    check (option string) "check has_changes" a.has_changes b.has_changes;
    if not (a.info = b.info) then fail "info differs";
    if not (a.system_info = b.system_info || except_system_info) then
      fail "system_info differs"

  let now () = Hsm_clock.now ()
  let write_lock = Lwt_mutex.create ()

  let with_write_lock f =
    let open Lwt.Infix in
    Lwt_mutex.with_lock write_lock (fun () ->
        try
          f () >|= fun k ->
          Metrics.write ();
          k
        with Invalid_argument txt ->
          Log.err (fun m -> m "Error while writing to key-value store: %s" txt);
          Lwt.return (Error (Internal_server_error, "Could not write to disk.")))

  let ptime_to_ms_int64 t =
    let d, ps = Ptime.(Span.to_d_ps (to_span t)) in
    Int64.(add (mul (of_int d) 86_400_000L) (div ps 1_000_000_000L))

  let decrypt_with_pass_key encrypted ~pass_key =
    let key = Crypto.GCM.of_secret pass_key in
    let adata = "passphrase" in
    Lwt_result.map_error
      (fun e -> (Forbidden, Fmt.str "%a" Crypto.pp_decryption_error e))
      (Lwt.return @@ Crypto.decrypt ~key ~adata encrypted)

  let encrypt_with_pass_key data ~pass_key =
    let key = Crypto.GCM.of_secret pass_key in
    let adata = "passphrase" in
    Crypto.encrypt Mirage_crypto_rng.generate ~key ~adata data

  let make_store_keys dk =
    let extend k t = Digestif.SHA256.(digest_string (k ^ t) |> to_raw_string) in
    ( extend dk "auth_store",
      extend dk "key_store",
      extend dk "namespace_store",
      extend dk "config_store" )

  let load_keys kv device_key pass_key =
    let open Lwt_result.Infix in
    let slot =
      Stores.Domain_key_store.(
        if Option.is_none pass_key then Unattended else Attended)
    in
    Lwt_result.map_error
      (function `Msg m -> (Forbidden, m))
      (Domain_key_store.get kv slot ~encryption_key:device_key)
    >>= fun data ->
    (match pass_key with
      | None -> Lwt.return_ok data
      | Some k -> decrypt_with_pass_key data ~pass_key:k)
    >|= fun domain_key ->
    let auth_store_key, key_store_key, namespace_store_key, config_store_key =
      make_store_keys domain_key
    in
    ( domain_key,
      auth_store_key,
      key_store_key,
      namespace_store_key,
      config_store_key )

  let unlock_store kv slot key =
    let open Lwt.Infix in
    let slot_str = Encrypted_store.slot_to_string slot in
    let current_version = Encrypted_store.current_version slot in
    Encrypted_store.unlock current_version slot ~key kv >>= function
    | Ok (`Version_greater (stored, _t)) ->
        (* upgrade code for authentication store *)
        Lwt.return
        @@ Error
             ( Internal_server_error,
               Fmt.str "%s store too old (%a), no migration code" slot_str
                 Version.pp stored )
    | Ok (`Kv store) -> Lwt.return @@ Ok store
    | Error (`Kv (`Not_found _)) when slot = Namespace ->
        Logs.warn (fun f ->
            f
              "This device has not been provisioned with a namespace store. \
               Initializing it on the fly with the provided key!");
        internal_server_error Write "provisioning namespace store"
          Encrypted_store.pp_write_error
          (Encrypted_store.initialize current_version Namespace ~key kv)
    | Error e ->
        internal_server_error Unlock
          ("connecting to " ^ slot_str ^ " store")
          Encrypted_store.pp_connect_error (Lwt_result.fail e)

  (* credential is device key with or without pass_key, depending on boot mode *)
  let unlock ?pass_key ~domain_store ~config_store ~cache_settings ~device_key
      () =
    let open Lwt_result.Infix in
    (* state is already checked in Handler_unlock.service_available *)
    load_keys domain_store device_key pass_key
    >>= fun (domain_key, as_key, ks_key, ns_key, config_key) ->
    let kv = domain_store.kv in
    internal_server_error Write "Unlock config store"
      Config_store.pp_write_error
      (Config_store.provide_config_domain_key config_store config_key)
    >>= fun () ->
    unlock_store kv Authentication as_key >>= fun auth_store ->
    unlock_store kv Key ks_key >>= fun key_store ->
    unlock_store kv Namespace ns_key >|= fun namespace_store ->
    let auth_store = User_store.connect ~settings:cache_settings auth_store in
    let key_store = Key_store.connect ~settings:cache_settings key_store in
    let namespace_store =
      Namespace_store.connect ~settings:cache_settings namespace_store
    in
    let keys = { domain_key; auth_store; key_store; namespace_store } in
    Operational keys

  let unlock_with_device_key kv ~device_key = unlock kv ~device_key

  (* Remember a digest of the unlock passphrase, for authenticating the
     "unlock" user in Failed state (see [User.is_failed_authenticated]). The
     caller sends it to S-Platform. *)
  let set_failed_unlock t ~unlock_salt ~pass_key =
    t.failed_unlock_salt <- Some unlock_salt;
    t.failed_unlock_digest <- Some (Crypto.failed_unlock_digest ~pass_key)

  let check_unlock_passphrase t passphrase =
    let** salt =
      internal_server_error Read "Get passphrase salt" Config_store.pp_error
        (Config_store.get t.config_store Config_store.Unlock_salt)
    in
    let pass_key = Crypto.key_of_passphrase ~salt passphrase in
    let device_key = t.device_key in
    let domain_store = Domain_key_store.connect t.kv t.system_info.deviceId in
    let* keys = load_keys domain_store device_key (Some pass_key) in
    match (keys, t.state) with
    | Ok (dk, _, _, _, _), Operational { domain_key = dk'; _ }
      when Eqaf.equal dk dk' ->
        Lwt.return_ok ()
    | _ -> Lwt.return_error (Forbidden, "unlock passphrase is incorrect.")

  let generate_cert priv =
    (* this is before provisioning, our posix time may be not accurate *)
    let valid_from = Ptime.epoch and valid_until = Ptime.max in
    let dn =
      [
        X509.Distinguished_name.(
          Relative_distinguished_name.singleton (CN (Common_name.v "keyfender")));
      ]
    in
    match X509.Signing_request.create dn priv with
    | Error e ->
        fatal "creating signing request"
          ~pp_error:X509.Validation.pp_signature_error e
    | Ok csr -> (
        match
          X509.Signing_request.sign csr ~valid_from ~valid_until priv dn
        with
        | Error e ->
            fatal "signing certificate signing request"
              ~pp_error:X509.Validation.pp_signature_error e
        | Ok cert -> (cert, priv))

  let san_ip_prefix = "IP:"

  let san_ip name =
    let n = String.length san_ip_prefix in
    if String.starts_with ~prefix:san_ip_prefix name then
      Some (Ipaddr.of_string (String.sub name n (String.length name - n)))
    else None

  let san_of_names names =
    (* support IP:X.X.X.X as syntax for IP SAN, like OpenSSL *)
    let ip_names, dns_names =
      List.partition_map
        (fun name ->
          match san_ip name with
          | Some (Error _) ->
              Logs.warn (fun f ->
                  f "using IP SAN '%s' as DNS: not a valid IP" name);
              Either.right name
          | Some (Ok ip) ->
              (* RFC 3280 4.2.1.7 par 6 *)
              Either.left (Ipaddr.to_octets ip)
          | None -> Either.right name)
        names
    in
    X509.General_name.(add DNS dns_names (add IP ip_names empty))

  let csr_extensions_of_san san_names =
    let ext_map =
      X509.Extension.(add Subject_alt_name (false, san_names) empty)
    in
    Some X509.Signing_request.Ext.(add Extensions ext_map empty)

  let create_csr_extensions subject =
    match subject.Json.subjectAltNames with
    | Some [] -> None
    | Some names -> csr_extensions_of_san (san_of_names names)
    | None ->
        csr_extensions_of_san
          X509.General_name.(add DNS [ subject.commonName ] empty)

  let is_host_name name =
    name <> ""
    && Result.is_ok (Result.bind (Domain_name.of_string name) Domain_name.host)

  let usable_peer_ip ip =
    (not (Ipaddr.is_multicast ip))
    && not (List.mem (Ipaddr.scope ip) Ipaddr.[ Point; Interface; Admin ])

  (* cluster peers dial each other by IP (there is no DNS on the platform),
     so a cluster certificate needs at least one IP SAN that a peer can reach;
     other entries don't hurt, so certificates from a CA may carry them *)
  let check_cluster_san san_names =
    let ips = Option.value ~default:[] (X509.General_name.find IP san_names) in
    let usable octets =
      Result.fold ~ok:usable_peer_ip
        ~error:(fun _ -> false)
        (Ipaddr.of_octets octets)
    in
    if List.exists usable ips then Ok ()
    else
      Error
        ( Bad_request,
          "cluster subject alternative names must contain at least one usable \
           IP address" )

  let certificate_chain kv tls_kind =
    let open Lwt_result.Infix in
    lwt_error_fatal "get private key from configuration store"
      ~pp_error:Config_store.pp_error
      (Config_store.get kv @@ Private_key tls_kind)
    >>= fun priv ->
    lwt_error_fatal "get certificate from configuration store"
      ~pp_error:Config_store.pp_error
      (Config_store.get kv @@ Certificate tls_kind)
    >|= fun (cert, chain) -> (cert, chain, priv)

  let remove_deprecated_time_offset config_store =
    let open Lwt_result.Infix in
    Config_store.remove config_store (Time_offset [@ocaml.warning "-3"])
    >|= fun () -> Log.debug (fun m -> m "removed deprecated time-offset key")

  let boot_config_store ?(failed_unlock_known = true) ~cache_settings
      config_store device_key =
    let open Lwt_result.Infix in
    lwt_error_fatal "get unlock-salt" ~pp_error:Config_store.pp_error
      (Config_store.get config_store Unlock_salt)
    >>= fun _ ->
    lwt_error_fatal "get unattended boot" ~pp_error:Config_store.pp_error
      (Config_store.get_opt config_store Unattended_boot)
    >>= function
    | Some true when not failed_unlock_known ->
        (* the passphrase unlock sets the authentication in Failed state *)
        Log.warn (fun m ->
            m "skipping unattended boot until unlocked with the passphrase");
        Config_store.forget_config_domain_key config_store;
        Lwt.return (Ok Locked)
    | Some true -> (
        let open Lwt.Infix in
        let domain_store =
          Domain_key_store.connect config_store.kv config_store.device_id
        in
        unlock_with_device_key ~cache_settings ~domain_store ~config_store
          ~device_key ()
        >|= function
        | Ok s -> Ok s
        | Error (_, msg) ->
            Log.err (fun m -> m "unattended boot failed with %s" msg);
            Ok Locked)
    | None | Some false ->
        Config_store.forget_config_domain_key config_store;
        Lwt.return (Ok Locked)

  let info t = t.info
  let own_cert t = tls_of t API |> own_cert_of

  let default_network_configuration net =
    let net, gateway =
      match String.split_on_char ',' net with
      | [ net ] -> (net, None)
      | [ net; gw ] -> (net, Some (Ipaddr.V4.of_string_exn gw))
      | _ -> failwith "Invalid default net config format"
    in
    let cidr = Ipaddr.V4.Prefix.of_string_exn net in
    { Json.ipv4 = { cidr; gateway }; ipv6 = None }

  let random n = Base64.encode_string @@ Mirage_crypto_rng.generate n

  let generate_id () =
    let (`Hex id) = Hex.of_string (Mirage_crypto_rng.generate 10) in
    id

  (*  Storage schema:
        /namespace_1
        ...
        /namespace_n
  *)
  module Namespace = struct
    let ns_src = Logs.Src.create "hsm.namespace" ~doc:"HSM namespace log"

    module Access = (val Logs.src_log ns_src : Logs.LOG)

    type id = string option

    let ns_store t =
      match t.state with
      | Operational keys -> keys.namespace_store
      | _ -> assert false

    let key_prefix namespace =
      match namespace with
      | None -> Mirage_kv.Key.empty
      | Some n -> Mirage_kv.Key.v ("." ^ n)

    let file_range namespace =
      let prefix = key_prefix namespace in
      (* list only the keys prefixed with ["namespace/0", "namespace0"[,
         to avoid listing subdirectories prefixed with '.'
         This allows efficient listing of keys from the root namespace (no
         matter how many namespaces or namespaced keys there are).
         Similarly, it will allow efficient listing of N-Keys without care for
         sub-namespaces if hierarchical namespaces are implemented, as long as
         each directory is prefixed by '.'.
      *)
      Kv_ext.Range.create ~prefix ~start:"0" ()

    let exists t = function
      | None ->
          (* Root namespace always exists *)
          Lwt_result.return true
      | Some n ->
          let open Lwt.Infix in
          let store = ns_store t in
          let key = Mirage_kv.Key.v n in
          internal_server_error Read "Exists key" Namespace_store.pp_read_error
            ( Namespace_store.get store key >|= function
              | Ok n' when n = n' -> Ok true
              | Error (`Store (`Not_found _)) -> Ok false
              | Error (`Store (`Kv (`Not_found _))) -> Ok false
              | Ok n' ->
                  Logs.err (fun f ->
                      f
                        "Namespace %s exists but its entry contains the wrong \
                         name (%s). Corrupted store?"
                        n n');
                  Error (`Store (`Not_found key))
              | Error e -> Error e )

    let create t = function
      | None -> Lwt_result.fail (Bad_request, "Root namespace always exists")
      | Some n ->
          let open Lwt_result.Infix in
          exists t (Some n) >>= fun namespace_exists ->
          if namespace_exists then
            Lwt_result.fail
              (Bad_request, Fmt.str "Namespace %s already exists" n)
          else
            let store = ns_store t in
            let key = Mirage_kv.Key.v n in
            with_write_lock (fun () ->
                internal_server_error Write "Create namespace"
                  Encrypted_store.pp_write_error
                  (Namespace_store.set store key n))
            >|= fun () -> Access.info (fun f -> f "created (%s)" n)

    let list t =
      let open Lwt_result.Infix in
      let store = ns_store t in
      internal_server_error Read "List namespaces" Encrypted_store.pp_error
        (Namespace_store.list store Mirage_kv.Key.empty)
      >>= fun xs ->
      let open Lwt.Infix in
      Lwt_list.map_s
        (function
          | n, `Dictionary ->
              Lwt.return
                (Error
                   ( Internal_server_error,
                     "Namespace store contains dictionary: "
                     ^ Mirage_kv.Key.to_string n ))
          | n, `Value -> Lwt.return_ok (Mirage_kv.Key.basename n))
        xs
      >|= fun l ->
      List.fold_right
        (fun acc x ->
          match (x, acc) with
          | Error e, _ -> Error e
          | _, Error e -> Error e
          | Ok l, Ok x -> Ok (x :: l))
        l (Ok [])

    let remove t = function
      | None -> Lwt_result.fail (Bad_request, "Cannot delete root namespace")
      | Some n ->
          let open Lwt_result.Infix in
          exists t (Some n) >>= fun namespace_exists ->
          if namespace_exists then
            (* Note that keys belonging to the namespace are not deleted here,
               but in the request handler instead *)
            let store = ns_store t in
            let key = Mirage_kv.Key.v n in
            with_write_lock (fun () ->
                internal_server_error Write "Delete namespace key"
                  Encrypted_store.pp_write_error
                  (Namespace_store.remove store key))
            >|= fun () -> Access.info (fun m -> m "removed (%s)" n)
          else
            Lwt_result.fail
              (Bad_request, Fmt.str "Namespace %s does not exist" n)
  end

  (*  Storage schema:
        /r_user_1
        ...
        /r_user_n
        /namespace_1~n1_user_1
        ...
        /namespace_1~n1_user_m
        ...
        /namespace_n~nn_user_m

        All functions take explicit nids (namespace, id) parameters, and never
        process a fully-qualified user name like "ns~id" as a single string.
        Parsing a string into a nid is assumed to be done in user-facing layers.
  *)
  module User = struct
    module Info = User_info

    let user_src = Logs.Src.create "hsm.user" ~doc:"HSM user log"

    module Access = (val Logs.src_log user_src : Logs.LOG)

    let pp_role ppf r =
      Fmt.string ppf
      @@
      match r with
      | `Administrator -> "R-Administrator"
      | `Operator -> "R-Operator"
      | `Metrics -> "R-Metrics"
      | `Backup -> "R-Backup"

    let make_store_key nid =
      let key = Nid.to_string nid in
      Mirage_kv.Key.(v key)

    let read store nid = User_store.get store (make_store_key nid)

    let write store nid data =
      with_write_lock (fun () ->
          let key = make_store_key nid in
          internal_server_error Write "Write user" User_store.pp_write_error
            (User_store.set store key data))

    (* functions below are exported, and take a Hsm.t directly, this the
       wrapper to unpack the auth_store handle. *)
    let in_store t =
      match t.state with
      | Operational keys -> keys.auth_store
      | _ -> assert false
    (* checked by webmachine Handler_user.service_available *)

    let get_user t nid =
      let keys = in_store t in
      read keys nid

    let is_failed_authenticated t nid ~passphrase =
      match (t.state, nid, t.failed_unlock_salt, t.failed_unlock_digest) with
      | ( Failed _,
          Nid.{ namespace = None; id = "unlock" },
          Some salt,
          Some digest ) ->
          let pass_key = Crypto.key_of_passphrase ~salt passphrase in
          Lwt.return (Eqaf.equal (Crypto.failed_unlock_digest ~pass_key) digest)
      (* Without an unlock passphrase the device could not be recovered. *)
      | Failed _, Nid.{ namespace = None; id = "unlock" }, None, None ->
          Lwt.return (String.equal passphrase "unlock")
      | _ -> Lwt.return_false

    let is_authenticated t nid ~passphrase =
      let open Lwt.Infix in
      get_user t nid >|= function
      | Error e ->
          Access.warn (fun m ->
              m "%a unauthenticated: %a" Nid.pp nid User_store.pp_read_error e);
          false
      | Ok user ->
          let pass = Crypto.stored_passphrase ~salt:user.salt passphrase in
          String.equal pass user.digest

    let is_authorized t nid role =
      let open Lwt.Infix in
      get_user t nid >>= function
      | Error e ->
          Access.warn (fun m ->
              m "%a unauthorized for %a: %a" Nid.pp nid pp_role role
                User_store.pp_read_error e);
          Lwt.return false
      | Ok user -> (
          if
            (* Check that namespace exists already *)
            user.role <> role
          then Lwt.return false
          else
            Namespace.exists t nid.namespace >|= function
            | Error _ | Ok false -> false
            | Ok true -> true)

    let exists t nid =
      let open Lwt_result.Infix in
      let store = in_store t in
      internal_server_error Read "Exists user" User_store.pp_error
        ( User_store.exists store (make_store_key nid) >|= function
          | None -> false
          | Some _ -> true )

    let get t nid =
      let store = in_store t in
      internal_server_error Read "Read user" User_store.pp_read_error
        (read store nid)

    let prepare_user ~name ~passphrase ~role =
      let salt = Mirage_crypto_rng.generate Crypto.passphrase_salt_len in
      let digest = Crypto.stored_passphrase ~salt passphrase in
      { User_info.name; salt; digest; role; tags = Json.TagSet.empty }

    let add t nid ~role ~passphrase ~name =
      let open Lwt_result.Infix in
      let store = in_store t in
      Lwt.bind (read store nid) (function
        | Error (`Store (`Kv (`Not_found _))) ->
            let user = prepare_user ~name ~passphrase ~role in
            write store nid user >|= fun () ->
            Access.info (fun m ->
                m "added %s (%a): %a" name Nid.pp nid pp_role role)
        | Ok _ -> Lwt.return (Error (Conflict, "user already exists"))
        | Error _ as e ->
            internal_server_error Read "Adding user" User_store.pp_read_error
              (Lwt.return e))

    let efficient_list t namespace =
      let store = in_store t in
      (* no prefix: user store is flat *)
      let range =
        match namespace with
        | None -> Kv_ext.Range.create ()
        | Some n ->
            let start = n ^ Nid.separator in
            let stop =
              Kv_ext.Range.range_end_of_prefix (Bytes.of_string start)
              |> Bytes.unsafe_to_string
            in
            Kv_ext.Range.create ~start ~stop ()
      in
      User_store.list_range store range

    let list ~namespace t =
      let open Lwt.Infix in
      efficient_list t namespace >>= function
      | Error (`Not_found _ | `Kv (`Not_found _)) -> Lwt_result.return []
      | Error e ->
          internal_server_error Read "List users" Key_store.pp_error
            (Lwt_result.fail e)
      | Ok xs ->
          Lwt.return_ok
            (List.filter_map
               (function
                 | id, `Value -> Some (Mirage_kv.Key.basename id) | _ -> None)
               xs)

    let remove t nid =
      let open Lwt_result.Infix in
      let store = in_store t in
      with_write_lock (fun () ->
          internal_server_error Write "Remove user" User_store.pp_write_error
            ( User_store.remove store (make_store_key nid) >|= fun () ->
              Access.info (fun m -> m "removed (%a)" Nid.pp nid) ))

    let set_passphrase t nid ~passphrase =
      let open Lwt_result.Infix in
      let store = in_store t in
      internal_server_error Read "Read user" User_store.pp_read_error
        (read store nid)
      >>= fun user ->
      let salt' = Mirage_crypto_rng.generate Crypto.passphrase_salt_len in
      let digest' = Crypto.stored_passphrase ~salt:salt' passphrase in
      let user' = { user with salt = salt'; digest = digest' } in
      write store nid user' >|= fun () ->
      Access.info (fun m -> m "changed %a (%s) passphrase" Nid.pp nid user.name)

    let add_tag t nid ~tag =
      let open Lwt_result.Infix in
      let store = in_store t in
      internal_server_error Read "Read user" User_store.pp_read_error
        (read store nid)
      >>= fun user ->
      if Info.role user = `Operator then
        if not (Json.TagSet.mem tag user.tags) then (
          let user' = { user with tags = Json.TagSet.add tag user.tags } in
          write store nid user' >|= fun () ->
          Access.info (fun m ->
              m "added a tag to %a (%s): %S" Nid.pp nid user.name tag);
          true)
        else Lwt.return_ok false
      else
        Lwt.return_error
          (Bad_request, "tag operations only exist on operator users")

    let remove_tag t nid ~tag =
      let open Lwt_result.Infix in
      let store = in_store t in
      internal_server_error Read "Read user" User_store.pp_read_error
        (read store nid)
      >>= fun user ->
      if Info.role user = `Operator then
        if Json.TagSet.mem tag user.tags then (
          let user' = { user with tags = Json.TagSet.remove tag user.tags } in
          write store nid user' >|= fun () ->
          Access.info (fun m ->
              m "removed a tag from %a (%s): %S" Nid.pp nid user.name tag);
          true)
        else Lwt.return_ok false
      else
        Lwt.return_error
          (Bad_request, "tag operations only exist on operator users")

    let list_digest t =
      let open Lwt.Infix in
      let store = in_store t in
      User_store.digest store Mirage_kv.Key.empty >|= function
      | Ok digest -> Some (to_hex digest)
      | Error _ -> None

    let digest t nid =
      let open Lwt.Infix in
      let store = in_store t in
      User_store.digest store (make_store_key nid) >|= function
      | Ok digest -> Some (to_hex digest)
      | Error _ -> None
  end

  (*  Storage schema:
        /root_key_n
        ...
        /root_key_n
        /.namespace_1/ns_key1
        ...
        /.namespace_1/ns_key_n
        ...
        /.namespace_n/ns_key_n
  *)
  module Key = struct
    let key_src = Logs.Src.create "hsm.key" ~doc:"HSM key log"

    module Access = (val Logs.src_log key_src : Logs.LOG)

    (* functions below are exported, and take a Hsm.t directly, this the
       wrapper to unpack the auth_store handle. *)
    let key_store t =
      match t.state with
      | Operational keys -> keys.key_store
      | _ -> assert false
    (* checked by webmachine Handler_keys.service_available *)

    let make_store_key ~namespace id =
      let prefix = Namespace.key_prefix namespace in
      Mirage_kv.Key.(prefix / id)

    let exists ~namespace t ~id =
      let open Lwt_result.Infix in
      let store = key_store t in
      let key = make_store_key ~namespace id in
      internal_server_error Read "Exists key" Encrypted_store.pp_error
        ( Key_store.exists store key >|= function
          | None -> false
          | Some _ -> true )

    let validate_restrictions ~user_info (restrictions : Json.restrictions) =
      if Json.TagSet.is_empty restrictions.tags then Ok ()
      else if Json.TagSet.disjoint restrictions.tags (User.Info.tags user_info)
      then Error (Forbidden, "tags restriction not met")
      else Ok ()

    (* boilerplate for dumping keys whose operations changed *)
    let cached_operations = Hashtbl.create 7

    let get_key t ~namespace id =
      let open Lwt_result.Infix in
      let store = key_store t in
      let key = make_store_key ~namespace id in
      internal_server_error Read "Read key" Key_store.pp_read_error
        (Key_store.get store key)
      >>= fun key ->
      let operations =
        match Hashtbl.find_opt cached_operations (namespace, id) with
        | None -> key.operations
        | Some v -> v
      in
      Lwt.return (Ok { key with operations })

    let efficient_list t ?with_prefix namespace =
      let store = key_store t in
      let range = Namespace.file_range namespace in
      let range =
        match with_prefix with
        | Some prefix when prefix <> "" ->
            let start = prefix in
            let stop =
              Kv_ext.Range.range_end_of_prefix (Bytes.of_string start)
              |> Bytes.unsafe_to_string
            in
            { range with start = Some start; stop = Some stop }
        | _ -> range
      in
      Key_store.list_range store range

    let list ?with_prefix ~namespace t ~filter_by_restrictions ~search_label
        ~user_nid =
      let open Lwt.Infix in
      efficient_list t ?with_prefix namespace >>= function
      | Error (`Not_found _ | `Kv (`Not_found _)) -> Lwt_result.return []
      | Error e ->
          internal_server_error Read "List keys" Key_store.pp_error
            (Lwt_result.fail e)
      | Ok xs ->
          let open Lwt_result.Infix in
          User.get t user_nid >>= fun user_info ->
          let open Lwt.Infix in
          let is_admin = User.Info.role user_info = `Administrator in
          let is_usable (k : Key_info.t) =
            validate_restrictions ~user_info k.restrictions |> Result.is_ok
          in
          let maybe_filter_labels lst =
            match search_label with
            | None -> lst
            | Some search_label ->
                let filter_label id =
                  get_key t ~namespace id >|= function
                  | Ok k when Json.Label.equal k.label search_label -> Some id
                  | _ -> None
                in
                let open Lwt_result.Syntax in
                let* lst in
                Lwt_list.filter_map_s filter_label lst >|= fun l -> Ok l
          in
          let values_id =
            List.filter_map
              (function
                | id, `Value -> Some (Mirage_kv.Key.basename id) | _ -> None)
              xs
          in
          let result =
            if is_admin || not filter_by_restrictions then
              (* bypass filter *)
              Lwt.return_ok values_id
            else
              (* keep only usable keys *)
              let filter id =
                get_key t ~namespace id >|= function
                | Ok k when is_usable k -> Some id
                | _ -> None
              in
              Lwt_list.filter_map_s filter values_id >|= fun l -> Ok l
          in
          maybe_filter_labels result

    let dump_keys t =
      let open Lwt.Infix in
      match t.state with
      | Unprovisioned | Locked | Failed _ -> Lwt.return_unit
      | Operational _ -> (
          with_write_lock (fun () ->
              let store = key_store t in
              Key_store.batch store (fun b ->
                  Hashtbl.fold
                    (fun (namespace, id) _ x ->
                      x >>= function
                      | Error e -> Lwt.return (Error e)
                      | Ok () -> (
                          get_key t ~namespace id >>= function
                          | Error (_, msg) ->
                              (* this should not happen *)
                              Log.err (fun m ->
                                  m "error %s while retrieving key %s" msg id);
                              Lwt.return (Ok ())
                          | Ok k -> (
                              let key = make_store_key ~namespace id in
                              Key_store.set b key k >>= function
                              | Ok () -> Lwt.return (Ok ())
                              | Error e ->
                                  Log.err (fun m ->
                                      m "error %a while writing key %s"
                                        Key_store.pp_write_error e id);
                                  Lwt.return (Ok ()))))
                    cached_operations (Lwt.return (Ok ()))))
          >|= function
          | Ok () -> Hashtbl.clear cached_operations
          | Error _ -> ())

    let encode_and_write t ~namespace id key =
      let store = key_store t and kv_key = make_store_key ~namespace id in
      Hashtbl.remove cached_operations (namespace, id);
      with_write_lock (fun () ->
          internal_server_error Write "Write key" Key_store.pp_write_error
            (Key_store.set store kv_key key))

    let add ~namespace ~id t mechanisms priv restrictions label =
      let open Lwt_result.Infix in
      let store = key_store t in
      let key = make_store_key ~namespace id in
      internal_server_error Read "Exist key" Key_store.pp_error
        (Key_store.exists store key)
      >>= function
      | Some _ ->
          Lwt.return
            (Error (Bad_request, "Key with id " ^ id ^ " already exists"))
      | None ->
          encode_and_write t ~namespace id
            {
              mechanisms;
              priv;
              cert = None;
              operations = 0;
              restrictions;
              label;
            }
          >|= fun () ->
          Access.info (fun f -> f "created (%s)" id);
          if not (Json.TagSet.is_empty restrictions.tags) then
            Access.info (fun f ->
                f "tags (%s): %s" id
                  (Json.TagSet.to_yojson restrictions.tags |> Yojson.to_string))

    open Stores.Key_info

    let add_json ~namespace ~id t mechanisms typ (key : Json.private_key)
        restrictions label =
      let b64err msg ctx data =
        Rresult.R.error_msgf
          "Invalid base64 encoded value (error: %s) in %S: %s" msg ctx data
      in
      let to_z ctx data =
        match Base64.decode data with
        | Ok num -> Ok (Mirage_crypto_pk.Z_extra.of_octets_be num)
        | Error (`Msg msg) -> b64err msg ctx data
      in
      let b64_data data =
        match Base64.decode data with
        | Ok k -> Ok k
        | Error (`Msg m) -> b64err m "data" data
      in
      let open Rresult.R.Infix in
      let prv t =
        X509.Private_key.of_string ~seed_or_data:`Data t key.data >>| fun p ->
        X509 p
      in
      match
        match typ with
        | Json.RSA ->
            to_z "primeP" key.primeP >>= fun p ->
            to_z "primeQ" key.primeQ >>= fun q ->
            to_z "publicExponent" key.publicExponent >>= fun e ->
            Mirage_crypto_pk.Rsa.priv_of_primes ~e ~p ~q >>| fun key ->
            X509 (`RSA key)
        | Generic -> b64_data key.data >>| fun k -> Generic k
        | Curve25519 -> prv `ED25519
        | EC_P224 -> Error (`Msg "P224 is unsupported")
        | EC_P256 -> prv `P256
        | EC_P384 -> prv `P384
        | EC_P521 -> prv `P521
        | EC_P256K1 -> prv `P256K1
        | BrainpoolP256 -> prv `BrainpoolP256
        | BrainpoolP384 -> prv `BrainpoolP384
        | BrainpoolP512 -> prv `BrainpoolP512
      with
      | Error (`Msg e) -> Lwt.return (Error (Bad_request, e))
      | Ok priv -> add ~namespace ~id t mechanisms priv restrictions label

    let add_pem ~namespace ~id t mechanisms data restrictions label =
      match X509.Private_key.decode_pem data with
      | Error (`Msg m) -> Lwt.return (Error (Bad_request, m))
      | Ok priv ->
          add ~namespace ~id t mechanisms (X509 priv) restrictions label

    let generate_x509 typ ~length =
      let open Rresult in
      (match typ with
        | `RSA when 1024 <= length && length <= 8192 -> Ok (Some length, `RSA)
        | `RSA -> Error (Bad_request, "Length must be between 1024 and 8192.")
        | rest -> Ok (None, rest))
      >>| fun (bits, typ) -> X509.Private_key.generate ?bits typ

    let generate_generic ~length =
      if 128 <= length && length <= 8192 then
        Ok (Mirage_crypto_rng.generate ((length + 7) / 8))
      else Error (Bad_request, "Length must be between 128 and 8192.")

    let generate_key typ ~length =
      let open Rresult in
      let gen t = generate_x509 t ~length >>| fun key -> X509 key in
      match typ with
      | Json.Generic -> generate_generic ~length >>| fun key -> Generic key
      | RSA -> gen `RSA
      | Curve25519 -> gen `ED25519
      | EC_P224 -> Error (Bad_request, "P224 is unsupported")
      | EC_P256 -> gen `P256
      | EC_P384 -> gen `P384
      | EC_P521 -> gen `P521
      | EC_P256K1 -> gen `P256K1
      | BrainpoolP256 -> gen `BrainpoolP256
      | BrainpoolP384 -> gen `BrainpoolP384
      | BrainpoolP512 -> gen `BrainpoolP512

    let generate ~namespace ~id t typ mechanisms ~length restrictions label =
      let open Lwt_result.Infix in
      Lwt.return (generate_key typ ~length) >>= fun priv ->
      Metrics.key_op `Generate;
      add ~namespace ~id t mechanisms priv restrictions label

    let remove ~namespace t ~id =
      let open Lwt_result.Infix in
      let store = key_store t in
      Hashtbl.remove cached_operations (namespace, id);
      let key = make_store_key ~namespace id in
      with_write_lock (fun () ->
          internal_server_error Write "Remove key" Key_store.pp_write_error
            ( Key_store.remove store key >|= fun () ->
              Access.info (fun m -> m "removed (%s)" id) ))

    let move ~namespace t ~current_id ~new_id =
      let open Lwt_result.Infix in
      let store = key_store t in
      let current_key = make_store_key ~namespace current_id in
      let new_key = make_store_key ~namespace new_id in
      with_write_lock (fun () ->
          (* Check if new key already exists *)
          internal_server_error Read "Check new key exists" Key_store.pp_error
            (Key_store.exists store new_key)
          >>= function
          | Some _ ->
              Lwt.return
                (Error
                   (Conflict, Printf.sprintf "Key '%s' already exists" new_id))
          | None ->
              (* Get the key data *)
              internal_server_error Read "Get key data" Key_store.pp_read_error
                (Key_store.get store current_key)
              >>= fun key_data ->
              let operations =
                match
                  Hashtbl.find_opt cached_operations (namespace, current_id)
                with
                | None -> key_data.operations
                | Some v -> v
              in
              let key_data = { key_data with operations } in
              (* Write to new location *)
              internal_server_error Write "Write moved key"
                Key_store.pp_write_error
                (Key_store.set store new_key key_data)
              >>= fun () ->
              (* Remove old location *)
              internal_server_error Write "Remove old key"
                Key_store.pp_write_error
                (Key_store.remove store current_key)
              >|= fun () ->
              (* Update cache *)
              Hashtbl.remove cached_operations (namespace, current_id);
              Access.info (fun m -> m "moved (%s) to (%s)" current_id new_id))

    let remove_all_in_namespace t ~namespace =
      let open Lwt.Infix in
      efficient_list t (Some namespace) >>= function
      | Error (`Not_found _ | `Kv (`Not_found _)) -> Lwt.return (Ok ())
      | Error _ as e ->
          internal_server_error Read "List keys" Key_store.pp_error
            (Lwt.return e)
      | Ok xs ->
          Lwt_list.filter_map_s
            (function
              | _, `Dictionary -> Lwt.return None
              | id, `Value ->
                  remove ~namespace:(Some namespace) t
                    ~id:(Mirage_kv.Key.basename id)
                  >|= fun r -> Some r)
            xs
          >|= List.fold_left
                (function Error e -> fun _ -> Error e | _ -> fun x -> x)
                (Ok ())

    let get_json ~namespace t ~id =
      let open Lwt_result.Infix in
      let open Mirage_crypto_ec in
      get_key t ~namespace id >|= fun pkey ->
      let public, typ =
        match pkey.priv with
        | X509 (`RSA k) ->
            let z_to_b64 n =
              Mirage_crypto_pk.Z_extra.to_octets_be n |> Base64.encode_string
            in
            let modulus = z_to_b64 k.Mirage_crypto_pk.Rsa.n
            and publicExponent = z_to_b64 k.Mirage_crypto_pk.Rsa.e in
            ( Json.rsa_public_key_to_yojson { Json.modulus; publicExponent },
              Json.RSA )
        | X509 (`ED25519 k) ->
            let data =
              Ed25519.(pub_of_priv k |> pub_to_octets) |> Base64.encode_string
            in
            (Json.ec_public_key_to_yojson { Json.data }, Json.Curve25519)
        | X509 (`P256 k) ->
            let data =
              P256.Dsa.(pub_of_priv k |> pub_to_octets) |> Base64.encode_string
            in
            (Json.ec_public_key_to_yojson { Json.data }, Json.EC_P256)
        | X509 (`P384 k) ->
            let data =
              P384.Dsa.(pub_of_priv k |> pub_to_octets) |> Base64.encode_string
            in
            (Json.ec_public_key_to_yojson { Json.data }, Json.EC_P384)
        | X509 (`P521 k) ->
            let data =
              P521.Dsa.(pub_of_priv k |> pub_to_octets) |> Base64.encode_string
            in
            (Json.ec_public_key_to_yojson { Json.data }, Json.EC_P521)
        | X509 (`P256K1 k) ->
            let data =
              P256k1.Dsa.(pub_of_priv k |> pub_to_octets)
              |> Base64.encode_string
            in
            (Json.ec_public_key_to_yojson { Json.data }, Json.EC_P256K1)
        | X509 (`BrainpoolP256 k) ->
            let data =
              BrainpoolP256.Dsa.(pub_of_priv k |> pub_to_octets)
              |> Base64.encode_string
            in
            (Json.ec_public_key_to_yojson { Json.data }, Json.BrainpoolP256)
        | X509 (`BrainpoolP384 k) ->
            let data =
              BrainpoolP384.Dsa.(pub_of_priv k |> pub_to_octets)
              |> Base64.encode_string
            in
            (Json.ec_public_key_to_yojson { Json.data }, Json.BrainpoolP384)
        | X509 (`BrainpoolP512 k) ->
            let data =
              BrainpoolP512.Dsa.(pub_of_priv k |> pub_to_octets)
              |> Base64.encode_string
            in
            (Json.ec_public_key_to_yojson { Json.data }, Json.BrainpoolP512)
        | Generic _ -> (`Null, Json.Generic)
      in
      Json.public_key_to_yojson
        {
          Json.mechanisms = pkey.mechanisms;
          typ;
          operations = pkey.operations;
          public;
          restrictions = pkey.restrictions;
          label = pkey.label;
        }

    let get_pem ~namespace t ~id =
      let open Lwt_result.Infix in
      get_key t ~namespace id >>= fun key ->
      Lwt_result.lift
      @@
      match key.priv with
      | X509 p ->
          let pub = X509.Private_key.public p in
          Ok (X509.Public_key.encode_pem pub)
      | Generic _ -> Error (Bad_request, "Generic keys have no public key")

    let get_cert ~namespace t ~id =
      let open Lwt_result.Infix in
      get_key t ~namespace id >|= fun key -> key.cert

    let set_cert t ~namespace ~id ~content_type data =
      let open Lwt_result.Infix in
      get_key t ~namespace id >>= fun key ->
      match key.cert with
      | Some _ ->
          Lwt.return (Error (Conflict, "Key already contains a certificate"))
      | None ->
          let key' = { key with cert = Some (content_type, data) } in
          encode_and_write t ~namespace id key'

    let remove_cert ~namespace t ~id =
      let open Lwt_result.Infix in
      get_key t ~namespace id >>= fun key ->
      match key.cert with
      | None ->
          Lwt.return
            (Error (Not_found, "There is no certificate for this KeyID."))
      | Some _ ->
          let key' = { key with cert = None } in
          encode_and_write t ~namespace id key'

    let get_restrictions ~namespace t ~id =
      let open Lwt_result.Infix in
      get_key t ~namespace id >|= fun key -> key.restrictions

    let get_label ~namespace t ~id =
      let open Lwt_result.Syntax in
      let+ key = get_key t ~namespace id in
      key.label

    let add_restriction_tags ~namespace t ~id ~tag =
      let open Lwt_result.Infix in
      get_key t ~namespace id >>= fun key ->
      if not (Json.TagSet.mem tag key.restrictions.tags) then (
        let restrictions' =
          { Json.tags = Json.TagSet.add tag key.restrictions.tags }
        in
        Access.info (fun f -> f "update (%s): added tag %S" id tag);
        encode_and_write t ~namespace id
          { key with restrictions = restrictions' }
        >|= fun () -> true)
      else Lwt.return_ok false

    let remove_restriction_tags ~namespace t ~id ~tag =
      let open Lwt_result.Infix in
      get_key t ~namespace id >>= fun key ->
      if Json.TagSet.mem tag key.restrictions.tags then (
        let restrictions' =
          { Json.tags = Json.TagSet.remove tag key.restrictions.tags }
        in
        Access.info (fun f -> f "update (%s): removed tag %S" id tag);
        encode_and_write t ~namespace id
          { key with restrictions = restrictions' }
        >|= fun () -> true)
      else Lwt.return_ok false

    module Oaep_md5 = Mirage_crypto_pk.Rsa.OAEP (Digestif.MD5)
    module Oaep_sha1 = Mirage_crypto_pk.Rsa.OAEP (Digestif.SHA1)
    module Oaep_sha224 = Mirage_crypto_pk.Rsa.OAEP (Digestif.SHA224)
    module Oaep_sha256 = Mirage_crypto_pk.Rsa.OAEP (Digestif.SHA256)
    module Oaep_sha384 = Mirage_crypto_pk.Rsa.OAEP (Digestif.SHA384)
    module Oaep_sha512 = Mirage_crypto_pk.Rsa.OAEP (Digestif.SHA512)

    let validate_restrictions t ~user_nid key_data =
      let open Lwt_result.Infix in
      User.get t user_nid >>= fun user_info ->
      let validation =
        if User.Info.role user_info = `Administrator then Ok ()
        else validate_restrictions ~user_info key_data.restrictions
      in
      Result.map (fun () -> key_data) validation |> Lwt.return

    let csr_pem t ~namespace ~id ~user_nid subject =
      let open Lwt_result.Infix in
      get_key t ~namespace id >>= validate_restrictions t ~user_nid
      >>= fun key ->
      let dn = Json.to_distinguished_name subject in
      let extensions = create_csr_extensions subject in
      Lwt_result.lift
      @@
      match key.priv with
      | X509 p -> (
          match X509.Signing_request.create dn ?extensions p with
          | Error (`Msg e) ->
              Error (Bad_request, "creating signing request: " ^ e)
          | Ok c -> Ok (X509.Signing_request.encode_pem c))
      | Generic _ ->
          Error (Bad_request, "Generic keys can't create certificates")

    let set_label ~namespace t ~id ~user_nid ~(label : Json.Label.t) =
      let open Lwt_result.Syntax in
      let** key = get_key t ~namespace id in
      let** key = validate_restrictions t ~user_nid key in
      Access.info (fun f ->
          f "update (%s): label is now '%s'" id (label :> string));
      if key.label <> label then
        let+ () = encode_and_write t ~namespace id { key with label } in
        true
      else Lwt.return_ok false

    let decrypt t ~namespace ~id ~user_nid ~iv decrypt_mode data =
      let open Lwt_result.Infix in
      get_key t ~namespace id >>= validate_restrictions t ~user_nid
      >>= fun key_data ->
      let oneline = Astring.String.(concat ~sep:"" (cuts ~sep:"\n" data)) in
      Lwt_result.lift
        (let open Rresult.R.Infix in
         match Base64.decode oneline with
         | Error (`Msg msg) ->
             Error
               (Bad_request, "Couldn't decode data from base64: " ^ msg ^ ".")
         | Ok encrypted_data ->
             if
               Json.MS.mem
                 (Json.mechanism_of_decrypt_mode decrypt_mode)
                 key_data.mechanisms
             then (
               (match key_data.priv with
                 | X509 (`RSA key) -> (
                     let dec_cs =
                       match decrypt_mode with
                       | Json.RAW -> (
                           try
                             Some
                               (Mirage_crypto_pk.Rsa.decrypt ~key encrypted_data)
                           with Mirage_crypto_pk.Rsa.Insufficient_key -> None)
                       | PKCS1 ->
                           Mirage_crypto_pk.Rsa.PKCS1.decrypt ~key
                             encrypted_data
                       | OAEP_MD5 -> Oaep_md5.decrypt ~key encrypted_data
                       | OAEP_SHA1 -> Oaep_sha1.decrypt ~key encrypted_data
                       | OAEP_SHA224 -> Oaep_sha224.decrypt ~key encrypted_data
                       | OAEP_SHA256 -> Oaep_sha256.decrypt ~key encrypted_data
                       | OAEP_SHA384 -> Oaep_sha384.decrypt ~key encrypted_data
                       | OAEP_SHA512 -> Oaep_sha512.decrypt ~key encrypted_data
                       | AES_CBC | AES_GCM -> None
                     in
                     match dec_cs with
                     | None -> Error (Bad_request, "Decryption failure")
                     | Some cs -> Ok cs)
                 | Generic key -> (
                     match decrypt_mode with
                     | Json.AES_CBC -> (
                         match iv with
                         | None ->
                             Error (Bad_request, "AES-CBC decrypt requires IV")
                         | Some iv -> (
                             try
                               let iv = Base64.decode_exn iv in
                               let key = Mirage_crypto.AES.CBC.of_secret key in
                               Ok
                                 (Mirage_crypto.AES.CBC.decrypt ~key ~iv
                                    encrypted_data)
                             with Invalid_argument err ->
                               Error (Bad_request, "Decryption failed: " ^ err))
                         )
                     | Json.AES_GCM -> (
                         match iv with
                         | None ->
                             Error (Bad_request, "AES-GCM decrypt requires IV")
                         | Some iv -> (
                             try
                               let nonce = Base64.decode_exn iv in
                               let key = Mirage_crypto.AES.GCM.of_secret key in
                               (* encrypted_data is ciphertext || 16 byte tag *)
                               match
                                 Mirage_crypto.AES.GCM.authenticate_decrypt ~key
                                   ~nonce encrypted_data
                               with
                               | Some data -> Ok data
                               | None ->
                                   Error (Bad_request, "Decryption failure")
                             with Invalid_argument err ->
                               Error (Bad_request, "Decryption failed: " ^ err))
                         )
                     | _ ->
                         Error
                           ( Bad_request,
                             "decrypt mode not supported by Generic key" ))
                 | _ ->
                     Error
                       ( Bad_request,
                         "Decryption only supported for RSA and Generic keys."
                       ))
               >>= fun data ->
               Metrics.key_op `Decrypt;
               Hashtbl.replace cached_operations (namespace, id)
                 (succ key_data.operations);
               Ok (Base64.encode_string data))
             else
               Error
                 ( Bad_request,
                   "Key mechanisms do not allow requested decryption." ))

    let encrypt t ~namespace ~id ~user_nid ~iv encrypt_mode data =
      let open Lwt_result.Infix in
      get_key t ~namespace id >>= validate_restrictions t ~user_nid
      >>= fun key_data ->
      let oneline = Astring.String.(concat ~sep:"" (cuts ~sep:"\n" data)) in
      Lwt_result.lift
        (let open Rresult.R.Infix in
         match Base64.decode oneline with
         | Error (`Msg msg) ->
             Error
               (Bad_request, "Couldn't decode data from base64: " ^ msg ^ ".")
         | Ok message_data ->
             if
               Json.MS.mem
                 (Json.mechanism_of_encrypt_mode encrypt_mode)
                 key_data.mechanisms
             then (
               (match key_data.priv with
                 | Generic key -> (
                     match encrypt_mode with
                     | Json.AES_CBC -> (
                         try
                           let iv =
                             match iv with
                             | None ->
                                 Mirage_crypto_rng.generate
                                   Mirage_crypto.AES.CBC.block_size
                             | Some iv -> Base64.decode_exn iv
                           in
                           let key = Mirage_crypto.AES.CBC.of_secret key in
                           Ok
                             ( Mirage_crypto.AES.CBC.encrypt ~key ~iv
                                 message_data
                               |> Base64.encode_string,
                               Some (Base64.encode_string iv) )
                         with Invalid_argument err ->
                           Error (Bad_request, "Encryption failed: " ^ err))
                     | Json.AES_GCM -> (
                         match iv with
                         | Some _ ->
                             (* reusing a nonce with the same key breaks GCM *)
                             Error
                               ( Bad_request,
                                 "AES-GCM encrypt does not accept an IV, a \
                                  random one is generated" )
                         | None -> (
                             try
                               let nonce = Mirage_crypto_rng.generate 12 in
                               let key = Mirage_crypto.AES.GCM.of_secret key in
                               Ok
                                 ( Mirage_crypto.AES.GCM.authenticate_encrypt
                                     ~key ~nonce message_data
                                   |> Base64.encode_string,
                                   Some (Base64.encode_string nonce) )
                             with Invalid_argument err ->
                               Error (Bad_request, "Encryption failed: " ^ err))
                         ))
                 | _ ->
                     Error
                       ( Bad_request,
                         "Encryption only supported for Generic keys." ))
               >>= fun (cs, iv) ->
               Metrics.key_op `Encrypt;
               Hashtbl.replace cached_operations (namespace, id)
                 (succ key_data.operations);
               Ok (cs, iv))
             else
               Error
                 ( Bad_request,
                   "Key mechanisms do not allow requested encryption." ))

    let sign t ~namespace ~id ~user_nid sign_mode data =
      let open Lwt_result.Infix in
      get_key t ~namespace id >>= validate_restrictions t ~user_nid
      >>= fun key_data ->
      let oneline = Astring.String.(concat ~sep:"" (cuts ~sep:"\n" data)) in
      match Base64.decode oneline with
      | Error (`Msg msg) ->
          Lwt.return
            (Error
               (Bad_request, "Couldn't decode data from base64: " ^ msg ^ "."))
      | Ok to_sign ->
          if
            Json.MS.mem
              (Json.mechanism_of_sign_mode sign_mode)
              key_data.mechanisms
          then
            let open Rresult.R.Infix in
            Lwt.return
              ( (match (key_data.priv, sign_mode) with
                  | X509 (`RSA key), Json.PKCS1 -> (
                      (* The PKCS#11 mechanism CKM_RSA_PKCS expects that the
                       _application_ prepends the DigestInfo, and therfore we
                       can't use the normal sign interface. *)
                      try
                        Ok (Mirage_crypto_pk.Rsa.PKCS1.sig_encode ~key to_sign)
                      with Mirage_crypto_pk.Rsa.Insufficient_key ->
                        Error
                          (Bad_request, "Signing failure: RSA key too short."))
                  | X509 (`P256K1 key), BIP340 -> (
                      try
                        let r, s =
                          Mirage_crypto_ec.P256k1.Dsa_bip340.sign_bip340 ~key
                            to_sign
                        in
                        Ok (r ^ s)
                      with Invalid_argument x ->
                        Error (Bad_request, "Signing failure: " ^ x))
                  | Generic _, _ ->
                      Error (Bad_request, "Generic keys can't sign.")
                  | X509 priv, _ ->
                      (match (priv, sign_mode) with
                        | `RSA _, Json.PSS_MD5 ->
                            Ok (`RSA_PSS, `MD5, `Digest to_sign)
                        | `RSA _, PSS_SHA1 ->
                            Ok (`RSA_PSS, `SHA1, `Digest to_sign)
                        | `RSA _, PSS_SHA224 ->
                            Ok (`RSA_PSS, `SHA224, `Digest to_sign)
                        | `RSA _, PSS_SHA256 ->
                            Ok (`RSA_PSS, `SHA256, `Digest to_sign)
                        | `RSA _, PSS_SHA384 ->
                            Ok (`RSA_PSS, `SHA384, `Digest to_sign)
                        | `RSA _, PSS_SHA512 ->
                            Ok (`RSA_PSS, `SHA512, `Digest to_sign)
                        | `ED25519 _, EdDSA ->
                            Ok (`ED25519, `SHA512, `Message to_sign)
                        | `P256 _, ECDSA -> Ok (`ECDSA, `SHA256, `Digest to_sign)
                        | `P384 _, ECDSA -> Ok (`ECDSA, `SHA384, `Digest to_sign)
                        | `P521 _, ECDSA -> Ok (`ECDSA, `SHA512, `Digest to_sign)
                        | `P256K1 _, ECDSA ->
                            Ok (`ECDSA, `SHA256, `Digest to_sign)
                        | `BrainpoolP256 _, ECDSA ->
                            Ok (`ECDSA, `SHA256, `Digest to_sign)
                        | `BrainpoolP384 _, ECDSA ->
                            Ok (`ECDSA, `SHA384, `Digest to_sign)
                        | `BrainpoolP512 _, ECDSA ->
                            Ok (`ECDSA, `SHA512, `Digest to_sign)
                        | _ -> Error (Bad_request, "invalid sign mode"))
                      >>= fun (scheme, hash, data) ->
                      Rresult.R.reword_error
                        (function `Msg m -> (Bad_request, m))
                        (X509.Private_key.sign ~rand_k:true hash ~scheme priv
                           data))
              >>| fun signature ->
                Metrics.key_op `Sign;
                Hashtbl.replace cached_operations (namespace, id)
                  (succ key_data.operations);
                Base64.encode_string signature )
          else
            Lwt.return
              (Error
                 (Bad_request, "Key mechanisms do not allow requested signing."))

    let list_digest ~namespace t ~filter_by_restrictions =
      let open Lwt.Infix in
      if filter_by_restrictions then Lwt.return_none
      else
        let key = Namespace.key_prefix namespace in
        let store = key_store t in
        Key_store.digest store key >|= function
        | Ok digest -> Some (to_hex digest)
        | Error _ -> None

    let digest ~namespace t ~id =
      let open Lwt.Infix in
      let store = key_store t in
      Key_store.digest store (make_store_key ~namespace id) >|= function
      | Ok digest -> Some (to_hex digest)
      | Error _ -> None
  end

  module Cluster = struct
    include KV.Cluster
    open Lwt.Infix

    let to_hsm_error t =
      Result.map_error
        (function
          | `Precondition_failed
              ("etcdserver: too many learner members in cluster" as s) ->
              (Conflict, "cluster has learners: " ^ s)
          | `Precondition_failed msg -> (Precondition_failed, msg)
          | `Cluster_error s -> (Bad_request, "cluster error: " ^ s))
        t

    let diagnose t =
      (* TODO: health events with timestamps? *)
      with_write_lock @@ fun () ->
      let open Lwt.Syntax in
      let* () = Lwt_mvar.put t.mbox Diagnose in
      let open Lwt_result.Syntax in
      let* data_opt =
        Lwt_mvar.take t.res_mbox
        |> Lwt_result.map_error (fun msg ->
            Log.warn (fun m -> m "getting diagnostics failed: %s" msg);
            (Bad_request, "getting diagnostics failed: " ^ msg))
      in
      match data_opt with
      | EmptyResult ->
          Lwt.return_error (Bad_request, "Got empty diagnostics reply")
      | DiagnoseResult data -> Lwt.return_ok data

    let member_list t = member_list t.kv >|= to_hsm_error

    let force_new t =
      with_write_lock @@ fun () ->
      let open Lwt.Syntax in
      let* () = Lwt_mvar.put t.mbox Force_new_cluster in
      Lwt_mvar.take t.res_mbox
      |> Lwt_result.map_error (fun msg ->
          Log.err (fun m -> m "forcing new cluster failed: %s" msg);
          (Bad_request, "forcing new cluster failed: " ^ msg))
      |> Lwt_result.map ignore

    let is_clustered t =
      let** list = member_list t in
      Lwt_result.return (List.length list >= 2)

    let assert_cluster_ca_installed t =
      let** cluster_ca_opt =
        internal_server_error Read "Read cluster CA" Config_store.pp_error
          (Config_store.get_opt t.config_store Cluster_CA)
      in
      match cluster_ca_opt with
      | None ->
          Lwt.return
            (Error
               ( Precondition_failed,
                 "Please install a cluster CA before performing cluster \
                  operations" ))
      | Some _ -> Lwt_result.return ()

    let member_exists ~id t =
      let open Lwt_result.Infix in
      member_list t >|= fun member_list ->
      List.exists (fun member -> member.KV.Cluster.id = id) member_list

    let member_remove ~id t =
      let** () = assert_cluster_ca_installed t in
      member_remove ~id t.kv >|= to_hsm_error

    let member_update ~id ~urls t =
      let** () = assert_cluster_ca_installed t in
      member_update ~id ~urls t.kv >|= to_hsm_error

    let member_promote ~id t =
      let** () = assert_cluster_ca_installed t in
      member_promote ~id t.kv >|= to_hsm_error

    let member_add ~urls t =
      (* prepare a joiner kit for the new node to be able to
         get the domain key *)
      let** () = assert_cluster_ca_installed t in
      let** unlock_salt =
        internal_server_error Read "Read unlock salt" Config_store.pp_error
          (Config_store.get t.config_store Unlock_salt)
      in
      let** backup_key_opt =
        internal_server_error Read "Read backup key" Config_store.pp_error
          (Config_store.get_opt t.config_store Backup_key)
      in
      let** backup_key =
        match backup_key_opt with
        | None ->
            Lwt.return
              (Error
                 ( Precondition_failed,
                   "Please configure a backup key before adding new cluster \
                    members" ))
        | Some key -> Lwt_result.return key
      in
      let** backup_salt =
        internal_server_error Read "Read backup salt" Config_store.pp_error
          (Config_store.get t.config_store Backup_salt)
      in
      let domain_store = Domain_key_store.connect t.kv t.system_info.deviceId in
      let encryption_key = t.device_key in
      let** locked_domain_key =
        internal_server_error Read "Read locked domain key"
          Config_store.pp_error
          (Domain_key_store.get domain_store Attended ~encryption_key)
      in
      let backup_key' = Crypto.GCM.of_secret backup_key in
      let encrypted_locked_domkey =
        let adata = "domain-key" in
        Crypto.encrypt Mirage_crypto_rng.generate ~key:backup_key' ~adata
          locked_domain_key
      in
      let encrypted_unlock_salt =
        let adata = "unlock-salt" in
        Crypto.encrypt Mirage_crypto_rng.generate ~key:backup_key' ~adata
          unlock_salt
      in
      let joiner_kit =
        {
          Json.backup_salt = Base64.encode_string backup_salt;
          unlock_salt = Base64.encode_string encrypted_unlock_salt;
          locked_domain_key = Base64.encode_string encrypted_locked_domkey;
        }
      in
      let joiner_kit =
        Json.joiner_kit_to_yojson joiner_kit
        |> Yojson.Safe.to_string |> Base64.encode_string
      in
      let** member_list =
        member_add ~urls ~learner:true t.kv >|= to_hsm_error
      in
      Lwt_result.return
        {
          Json.joiner_kit;
          members =
            List.map
              (fun m : Json.join_req_member ->
                {
                  name = m.name;
                  urls = m.urls;
                  id = Some m.id;
                  learner = Some m.learner;
                })
              member_list;
          backup_passphrase = None;
        }
  end

  module Config = struct
    let unattended_boot t =
      let open Lwt_result.Infix in
      internal_server_error Read "Read unattended boot" Config_store.pp_error
        ( Config_store.get_opt t.config_store Unattended_boot >|= function
          | None -> false
          | Some v -> v )

    (* must only be called within a write lock *)
    let set_unattended_boot' t status =
      let open Lwt_result.Infix in
      let status_b = Option.is_some status in
      internal_server_error Write "Write unattended boot"
        Config_store.pp_write_error
        (Config_store.set t.config_store Unattended_boot status_b)
      >>= fun () ->
      let domain_store = Domain_key_store.connect t.kv t.system_info.deviceId in
      match status with
      | Some keys ->
          let encryption_key = t.device_key in
          internal_server_error Write "Write unattended Domain Key"
            KV.pp_write_error
            (Domain_key_store.set domain_store Unattended ~encryption_key
               keys.domain_key)
      | None ->
          internal_server_error Write "Remove unattended Domain Key"
            KV.pp_write_error
            (Domain_key_store.remove domain_store Unattended)

    let set_unattended_boot t status =
      (* (a) change setting in configuration store *)
      (* (b) add or remove to domain_key store *)
      match t.state with
      | Operational keys ->
          with_write_lock (fun () ->
              let status = if status then Some keys else None in
              set_unattended_boot' t status)
      | _ -> assert false
    (* Handler_config.service_available checked that we are operational *)

    let unattended_boot_digest t =
      let open Lwt.Infix in
      Config_store.digest t.config_store Unattended_boot >|= function
      | Ok digest -> Some (to_hex digest)
      | Error _ -> None

    let tls_public_pem t tls_kind =
      let t = tls_of t tls_kind in
      let public = X509.Private_key.public t.key in
      Lwt.return (X509.Public_key.encode_pem public)

    let tls_public_pem_digest t tls_kind =
      let open Lwt.Infix in
      Config_store.digest t.config_store (Private_key tls_kind) >|= function
      | Ok digest -> Some (to_hex digest)
      | Error _ -> None

    let tls_cert_pem t tls_kind =
      let t = tls_of t tls_kind in
      let chain = t.public.cert :: t.public.chain in
      Lwt.return (X509.Certificate.encode_pem_multiple chain)

    let tls_cluster_ca t =
      let open Lwt.Infix in
      Config_store.get t.config_store Cluster_CA >|= function
      | Error _ -> None
      | Ok x ->
          let cert = X509.Certificate.encode_pem x in
          Some cert

    (* Send a (possibly partial) local_conf to S-Platform. Absent fields (None)
       keep their existing values on the platform side. *)
    let push_local_config conf t =
      Logs.debug (fun f -> f "caching config to the platform");
      let* () = Lwt_mvar.put t.mbox (Set_local_config conf) in
      Lwt_mvar.take t.res_mbox
      |> Lwt_result.map_error (fun msg ->
          Log.warn (fun m -> m "setting local config failed: %s" msg);
          (Bad_request, "setting local config failed: " ^ msg))
      |> Lwt_result.map ignore

    let push_failed_unlock t =
      push_local_config
        {
          Json.empty_local_conf with
          failed_unlock_salt =
            Option.map Base64.encode_string t.failed_unlock_salt;
          failed_unlock_digest =
            Option.map Base64.encode_string t.failed_unlock_digest;
        }
        t

    (* Full sync: reads all known fields and sends them. Used at provisioning,
       join-cluster, restore, and other operations that establish the full
       platform state. time_ms is forwarded to S-Platform to set its clock. *)
    let set_local_config ?(time_ms = None) t =
      let* tls_cluster_ca = tls_cluster_ca t in
      let device_id = t.system_info.deviceId in
      let* tls_cert = tls_cert_pem t API in
      let* tls_cluster_cert = tls_cert_pem t Cluster in
      let tls_key = (tls_of t API).key |> X509.Private_key.encode_pem in
      let tls_cluster_key =
        (tls_of t Cluster).key |> X509.Private_key.encode_pem
      in
      let** network_config =
        internal_server_error Read "Read network config" Config_store.pp_error
          Config_store.(get_opt t.config_store Ip_config)
      in
      let** ntp_ip =
        internal_server_error Read "Read NTP IP" Config_store.pp_error
          Config_store.(get_opt t.config_store Ntp_ip)
      in
      let** nts_name =
        internal_server_error Read "Read NTS name" Config_store.pp_error
          Config_store.(get_opt t.config_store Nts_name)
      in
      let local_config =
        {
          Json.device_id = Some device_id;
          tls_cert = Some tls_cert;
          tls_cluster_cert = Some tls_cluster_cert;
          tls_cluster_key = Some tls_cluster_key;
          tls_cluster_ca;
          tls_key = Some tls_key;
          network_config;
          failed_unlock_salt =
            Option.map Base64.encode_string t.failed_unlock_salt;
          failed_unlock_digest =
            Option.map Base64.encode_string t.failed_unlock_digest;
          ntp_ip = Json.set_or_clear ntp_ip;
          nts_name = Json.set_or_clear nts_name;
          time_ms;
        }
      in
      push_local_config local_config t

    let change_unlock_passphrase t ~new_passphrase ~current_passphrase =
      match t.state with
      | Operational keys ->
          let open Lwt_result.Infix in
          check_unlock_passphrase t current_passphrase >>= fun () ->
          let salt = Mirage_crypto_rng.generate Crypto.salt_len in
          let pass_key = Crypto.key_of_passphrase ~salt new_passphrase in
          with_write_lock (fun () ->
              Config_store.batch t.config_store (fun b ->
                  internal_server_error Write "Write unlock salt"
                    Config_store.pp_write_error
                    (Config_store.set b Unlock_salt salt)
                  >>= fun () ->
                  let enc_dk =
                    encrypt_with_pass_key keys.domain_key ~pass_key
                  in
                  let encryption_key = t.device_key in
                  let domain_store =
                    Domain_key_store.connect b.kv b.device_id
                  in
                  internal_server_error Write "Write passphrase domain key"
                    KV.pp_write_error
                    (Domain_key_store.set domain_store Attended enc_dk
                       ~encryption_key)))
          >>= fun () ->
          set_failed_unlock t ~unlock_salt:salt ~pass_key;
          push_failed_unlock t
      | _ -> assert false
    (* Handler_config.service_available checked that we are operational *)

    let check_ca_signs_cert t ~chain ~ca =
      let is_mock = t.system_info.hardwareVersion = "N/A" in
      let time () = if is_mock then None else Some (now ()) in
      X509.Validation.verify_chain ~anchors:[ ca ] ~time ~host:None chain

    let set_tls_cluster_ca t cert_data =
      let tls = tls_of t Cluster in
      let is_mock = t.system_info.hardwareVersion = "N/A" in
      let time = if is_mock then None else Some (now ()) in
      let open Lwt_result.Infix in
      Cluster.is_clustered t >>= fun is_clustered ->
      (if is_clustered then
         Lwt_result.fail
           ( Precondition_failed,
             "cannot change the cluster CA in an active cluster. Dismantle the \
              cluster first." )
       else Lwt_result.return ())
      >>= fun () ->
      match X509.Certificate.decode_pem cert_data with
      | Error (`Msg m) -> Lwt.return (Error (Bad_request, m))
      | Ok cert ->
          (* check this is indeed a CA *)
          Rresult.R.error_to_msg ~pp_error:X509.Validation.pp_ca_error
            (X509.Validation.valid_ca ?time cert)
          |> Result.map_error (fun (`Msg msg) ->
              let msg = Fmt.str "this is not a valid CA: %s" msg in
              (Bad_request, msg))
          |> Lwt.return
          >>= fun () ->
          (* check TLS cert is signed by this *)
          Rresult.R.error_to_msg ~pp_error:X509.Validation.pp_chain_error
            (check_ca_signs_cert t
               ~chain:(tls.public.cert :: tls.public.chain)
               ~ca:cert)
          |> Result.map_error (fun (`Msg msg) ->
              let msg =
                Fmt.str "the installed TLS cert is not signed by this CA: %s"
                  msg
              in
              (Precondition_failed, msg))
          |> Lwt.return
          >>= fun _ ->
          with_write_lock (fun () ->
              internal_server_error Write "Write cluster CA"
                Config_store.pp_write_error
                (Config_store.set t.config_store Cluster_CA cert))
          >>= fun () ->
          let ca_pem = X509.Certificate.encode_pem cert in
          push_local_config
            { Json.empty_local_conf with tls_cluster_ca = Some ca_pem }
            t

    let local_config_tls_of tls_kind cert_pem key_pem =
      match tls_kind with
      | API ->
          {
            Json.empty_local_conf with
            tls_cert = Some cert_pem;
            tls_key = Some key_pem;
          }
      | Cluster ->
          {
            Json.empty_local_conf with
            tls_cluster_cert = Some cert_pem;
            tls_cluster_key = Some key_pem;
          }

    let tls_maybe_notify t tls_kind =
      if tls_kind = API then
        Lwt_result.ok (Lwt_mvar.put t.mbox (Tls (own_cert t)))
      else Lwt_result.return ()

    let set_tls_cert_pem t tls_kind cert_data =
      let tls = tls_of t tls_kind in
      (* validate the incoming chain (we'll use it for the TLS server):
         - there's one server certificate at either end (matching our private key)
         - the chain itself is properly signed (i.e. a full chain missing the TA)
         --> take the last element as TA (unchecked), and verify the chain!
      *)
      match X509.Certificate.decode_pem_multiple cert_data with
      | Error (`Msg m) -> Lwt.return @@ Error (Bad_request, m)
      | Ok [] -> Lwt.return @@ Error (Bad_request, "empty certificate chain")
      | Ok (cert :: chain) ->
          let check_signed_by_ca () =
            if tls_kind <> Cluster then Lwt.return_ok ()
            else
              (* if cluster-CA is set, the new cert has to be signed (at least) by the CA *)
              let open Lwt_result.Infix in
              Lwt_result.ok (Config_store.get t.config_store Cluster_CA)
              >>= function
              | Error _ -> Lwt_result.return ()
              | Ok ca ->
                  Lwt.return
                    (Rresult.R.error_to_msg
                       ~pp_error:X509.Validation.pp_chain_error
                       (check_ca_signs_cert t ~chain:(cert :: chain) ~ca)
                    |> Result.map (fun _ -> ())
                    |> Result.map_error (fun (`Msg msg) ->
                        let msg =
                          Fmt.str
                            "the cluster CA is set, and the given cert is not \
                             signed by it: %s"
                            msg
                        in
                        (Precondition_failed, msg)))
          in
          let key_eq a b =
            String.equal
              (X509.Public_key.fingerprint a)
              (X509.Public_key.fingerprint b)
          in
          if
            key_eq
              (X509.Private_key.public tls.key)
              (X509.Certificate.public_key cert)
          then (
            let valid =
              match List.rev chain with
              | [] -> Ok cert
              | ta :: chain' ->
                  let our_chain = cert :: List.rev chain' in
                  let time () = Some (now ()) in
                  Rresult.R.error_to_msg
                    ~pp_error:X509.Validation.pp_chain_error
                    (X509.Validation.verify_chain ~anchors:[ ta ] ~time
                       ~host:None our_chain)
            in
            match valid with
            | Error (`Msg m) -> Lwt.return @@ Error (Bad_request, m)
            | Ok _ ->
                let open Lwt_result.Infix in
                check_signed_by_ca () >>= fun () ->
                (if tls_kind <> Cluster then Lwt.return_ok ()
                 else
                   let san_names =
                     match
                       X509.Extension.find Subject_alt_name
                         (X509.Certificate.extensions cert)
                     with
                     | Some (_, san_names) -> san_names
                     | None -> X509.General_name.empty
                   in
                   Lwt.return (check_cluster_san san_names))
                >>= fun () ->
                with_write_lock (fun () ->
                    internal_server_error Write "Write certificate"
                      Config_store.pp_write_error
                      (Config_store.set t.config_store (Certificate tls_kind)
                         (cert, chain)))
                >>= fun r ->
                tls.public <- { cert; chain };
                tls_maybe_notify t tls_kind >>= fun () ->
                let cert_pem =
                  X509.Certificate.encode_pem_multiple (cert :: chain)
                in
                let key_pem = X509.Private_key.encode_pem tls.key in
                push_local_config
                  (local_config_tls_of tls_kind cert_pem key_pem)
                  t
                >|= fun () -> r)
          else
            Lwt.return
            @@ Error
                 ( Bad_request,
                   "public key in certificate does not match private key." )

    let tls_cert_digest t tls_kind =
      let open Lwt.Infix in
      Config_store.digest t.config_store (Certificate tls_kind) >|= function
      | Ok digest -> Some (to_hex digest)
      | Error _ -> None

    let tls_generate t tls_kind typ ~length =
      let tls = tls_of t tls_kind in
      let open Lwt_result.Infix in
      Lwt_result.ok (Config_store.get t.config_store Cluster_CA) >>= function
      | Ok _ca ->
          Lwt.return
            (Error
               ( Precondition_failed,
                 "cannot generate cert if cluster CA has been set" ))
      | Error _ ->
          (* generate key *)
          Lwt.return (Key.generate_x509 typ ~length) >>= fun priv ->
          (* generate self-signed certificate *)
          let cert, key = generate_cert priv in
          (* update store *)
          with_write_lock (fun () ->
              Config_store.batch t.config_store @@ fun kv ->
              internal_server_error Write "Write tls private key"
                Config_store.pp_write_error
                (Config_store.set kv (Private_key tls_kind) key)
              >>= fun () ->
              internal_server_error Write "Write tls certificate"
                Config_store.pp_write_error
                (Config_store.set kv (Certificate tls_kind) (cert, [])))
          >>= fun () ->
          (* update state *)
          tls.key <- key;
          tls.public <- { cert; chain = [] };
          (* notify server, if needed *)
          tls_maybe_notify t tls_kind >>= fun () ->
          let cert_pem = X509.Certificate.encode_pem cert in
          let key_pem = X509.Private_key.encode_pem key in
          push_local_config (local_config_tls_of tls_kind cert_pem key_pem) t

    let network t =
      let open Lwt.Infix in
      Config_store.(get t.config_store Ip_config) >>= function
      | Ok cfg -> Lwt.return cfg
      | Error e -> (
          Log.warn (fun m ->
              m "error %a while retrieving IP, using and storing default"
                Config_store.pp_error e);
          let network = default_network_configuration t.default_net in
          with_write_lock (fun () ->
              internal_server_error Write "Write network configuration"
                Config_store.pp_write_error
                Config_store.(set t.config_store Ip_config network))
          >|= function
          | Error (_, e) ->
              Log.warn (fun f -> f "failed to store network config: %s" e);
              network
          | Ok () -> network)

    let set_network t (network : Json.network) =
      let open Lwt_result.Infix in
      with_write_lock (fun () ->
          internal_server_error Write "Write network configuration"
            Config_store.pp_write_error
            Config_store.(set t.config_store Ip_config network))
      >>= fun r ->
      Lwt_result.ok (Lwt_mvar.put t.mbox (Network network)) >>= fun () ->
      push_local_config
        { Json.empty_local_conf with network_config = Some network }
        t
      >|= fun () -> r

    let network_digest t =
      let open Lwt.Infix in
      Config_store.digest t.config_store Ip_config >|= function
      | Ok digest -> Some (to_hex digest)
      | Error _ -> None

    (* without explicit names, a cluster CSR gets the configured IPs, and the
       common name for when the platform can resolve DNS *)
    let cluster_csr_extensions t (subject : Json.subject_req) =
      let open Lwt_result.Infix in
      (match subject.subjectAltNames with
        | Some names -> Lwt.return_ok names
        | None ->
            (* read only: unlike [network], don't store the default here, and
               don't guess an IP when the store fails *)
            internal_server_error Read "Read network configuration"
              Config_store.pp_error
              (Config_store.get_opt t.config_store Ip_config)
            >|= fun net ->
            let (net : Json.network) =
              match net with
              | Some net -> net
              | None -> default_network_configuration t.default_net
            in
            let ip addr = san_ip_prefix ^ Ipaddr.to_string addr in
            let v4 = ip (V4 (Ipaddr.V4.Prefix.address net.ipv4.cidr)) in
            let v6 =
              Option.map
                (fun (v6 : Json.network_v6) ->
                  ip (V6 (Ipaddr.V6.Prefix.address v6.cidr)))
                net.ipv6
            in
            let cn =
              if is_host_name subject.commonName then Some subject.commonName
              else None
            in
            List.filter_map Fun.id [ Some v4; v6; cn ])
      >>= fun names ->
      (* stricter than [check_cluster_san]: we don't create useless entries *)
      let invalid name =
        match san_ip name with
        | Some ip ->
            not (Result.fold ~ok:usable_peer_ip ~error:(fun _ -> false) ip)
        | None -> not (is_host_name name)
      in
      match List.find_opt invalid names with
      | Some name ->
          Lwt.return_error
            ( Bad_request,
              Fmt.str "invalid cluster subject alternative name: %S" name )
      | None ->
          let san_names = san_of_names names in
          Lwt.return
            (check_cluster_san san_names
            |> Result.map (fun () -> csr_extensions_of_san san_names))

    let tls_csr_pem t tls_kind subject =
      let open Lwt_result.Infix in
      (match tls_kind with
        | API -> Lwt.return_ok (create_csr_extensions subject)
        | Cluster -> cluster_csr_extensions t subject)
      >>= fun extensions ->
      let tls = tls_of t tls_kind in
      let dn = Json.to_distinguished_name subject in
      Lwt.return
        (match X509.Signing_request.create dn ?extensions tls.key with
        | Ok csr -> Ok (X509.Signing_request.encode_pem csr)
        | Error (`Msg m) -> Error (Bad_request, "while creating CSR: " ^ m))

    let default_log = { Json.ipAddress = None; port = 514; logLevel = Info }

    let log t =
      let open Lwt.Infix in
      Config_store.get_opt t.config_store Log_config >|= function
      | Ok None -> default_log
      | Ok (Some log) -> log
      | Error e ->
          Log.warn (fun m ->
              m "error %a while getting log configuration" Config_store.pp_error
                e);
          default_log

    let set_log t log =
      let open Lwt_result.Infix in
      with_write_lock (fun () ->
          internal_server_error Write "Write log config"
            Config_store.pp_write_error
            (Config_store.set t.config_store Log_config log))
      >>= fun r ->
      Lwt_result.ok (Lwt_mvar.put t.mbox (Log log)) >|= fun () -> r

    let log_digest t =
      let open Lwt.Infix in
      Config_store.digest t.config_store Log_config >|= function
      | Ok digest -> Some (to_hex digest)
      | Error _ -> None

    let check_backup_passphrase t passphrase =
      let** backup_key =
        internal_server_error Read "Read backup key" Config_store.pp_error
          (Config_store.get_opt t.config_store Backup_key)
      in
      let** valid =
        match backup_key with
        | None -> Lwt.return_ok (passphrase = "")
        | Some backup_key ->
            let** salt =
              internal_server_error Read "Read backup salt"
                Config_store.pp_error
                (Config_store.get t.config_store Backup_salt)
            in
            Lwt.return_ok
              (Eqaf.equal backup_key
                 (Crypto.key_of_passphrase ~salt passphrase))
      in
      if valid then Lwt.return_ok ()
      else Lwt.return_error (Forbidden, "backup passphrase is incorrect.")

    let change_backup_passphrase t ~new_passphrase ~current_passphrase =
      match t.state with
      | Operational _keys ->
          let open Lwt_result.Infix in
          check_backup_passphrase t current_passphrase >>= fun () ->
          let backup_salt = Mirage_crypto_rng.generate Crypto.salt_len in
          let backup_key =
            Crypto.key_of_passphrase ~salt:backup_salt new_passphrase
          in
          with_write_lock (fun () ->
              Config_store.batch t.config_store (fun b ->
                  internal_server_error Write "Write backup salt"
                    Config_store.pp_write_error
                    (Config_store.set b Backup_salt backup_salt)
                  >>= fun () ->
                  internal_server_error Write "Write backup key"
                    Config_store.pp_write_error
                    (Config_store.set b Backup_key backup_key)))
      | _ -> assert false
    (* Handler_config.service_available checked that we are operational *)

    let time _t = Lwt.return (now ())

    let set_time t time =
      let time_ms = Some (ptime_to_ms_int64 time) in
      push_local_config { Json.empty_local_conf with time_ms } t

    let ntp t =
      let open Lwt.Infix in
      Config_store.get_opt t.config_store Ntp_ip >>= fun ntp_ip_r ->
      Config_store.get_opt t.config_store Nts_name >>= fun nts_name_r ->
      let unwrap s = function
        | Ok x -> x
        | Error e ->
            Log.warn (fun m ->
                m "error %a while getting %s configuration"
                  Config_store.pp_error e s);
            None
      in
      let ntp_ip = unwrap "Ntp_ip" ntp_ip_r in
      let nts_name = unwrap "Nts_name" nts_name_r in
      Lwt.return { Json.ntpIP = ntp_ip; ntsName = nts_name }

    let set_ntp t (cfg : Json.ntp_config) =
      let open Lwt_result.Infix in
      let set_or_remove k = function
        | Some v ->
            internal_server_error Write
              (Fmt.str "Write %s" (Config_store.name k))
              Config_store.pp_write_error
              (Config_store.set t.config_store k v)
        | None ->
            internal_server_error Write
              (Fmt.str "Remove %s" (Config_store.name k))
              Config_store.pp_write_error
              (Config_store.remove t.config_store k)
      in
      with_write_lock (fun () ->
          set_or_remove Ntp_ip cfg.ntpIP >>= fun () ->
          set_or_remove Nts_name cfg.ntsName)
      >>= fun () ->
      push_local_config
        {
          Json.empty_local_conf with
          ntp_ip = Json.set_or_clear cfg.ntpIP;
          nts_name = Json.set_or_clear cfg.ntsName;
        }
        t
  end

  let unlock_with_passphrase t ~passphrase =
    let open Lwt_result.Infix in
    internal_server_error Read "Get passphrase salt" Config_store.pp_error
      (Config_store.get t.config_store Config_store.Unlock_salt)
    >>= fun salt ->
    let pass_key = Crypto.key_of_passphrase ~salt passphrase in
    let device_key = t.device_key in
    let domain_store = Domain_key_store.connect t.kv t.system_info.deviceId in
    unlock ~domain_store ~config_store:t.config_store
      ~cache_settings:t.cache_settings ~device_key ~pass_key ()
    >>= fun state' ->
    t.state <- state';
    match (t.failed_unlock_salt, t.failed_unlock_digest) with
    | Some s, Some _ when String.equal s salt -> Lwt_result.return ()
    | _ ->
        (* the failed-unlock digest is missing (e.g. after an update from
           < v5.0), or stale because the unlock salt changed: the unlock
           passphrase was replaced by a restore or a cluster join. *)
        set_failed_unlock t ~unlock_salt:salt ~pass_key;
        Config.push_failed_unlock t

  let network_configuration = Config.network

  let provision t ~unlock ~admin time =
    let open Lwt_result.Infix in
    (* state already checked in Handler_provision.service_available *)
    let start = now () in
    assert (state t = `Unprovisioned);
    let unlock_salt = Mirage_crypto_rng.generate Crypto.salt_len in
    let unlock_key = Crypto.key_of_passphrase ~salt:unlock_salt unlock in
    set_failed_unlock t ~unlock_salt ~pass_key:unlock_key;
    let domain_key = Mirage_crypto_rng.generate Crypto.key_len in
    let auth_store_key, key_store_key, namespace_store_key, config_store_key =
      make_store_keys domain_key
    in
    internal_server_error Write "Unlock config store"
      Config_store.pp_write_error
      (Config_store.provide_config_domain_key t.config_store config_store_key)
    >>= fun () ->
    with_write_lock (fun () ->
        Config_store.batch t.config_store (fun b ->
            internal_server_error Write "Initializing configuration store"
              Config_store.pp_write_error
              (Config_store.set b Version
                 Version.Current.config_and_domain_store)
            >>= fun () ->
            let write_tls_keys tls_kind =
              let tls = tls_of t tls_kind in
              internal_server_error Write "Writing private RSA key"
                Config_store.pp_write_error
                (Config_store.set b (Private_key tls_kind) tls.key)
              >>= fun () ->
              internal_server_error Write "Writing certificate chain key"
                Config_store.pp_write_error
                (Config_store.set b (Certificate tls_kind)
                   (tls.public.cert, tls.public.chain))
            in
            write_tls_keys API >>= fun () ->
            write_tls_keys Cluster >>= fun () ->
            let auth_store =
              Encrypted_store.v Authentication ~key:auth_store_key t.kv
            in
            let a_v_key, a_v_value =
              Encrypted_store.prepare_set auth_store Version.filename
                Version.(to_string Version.Current.authentication_store)
            in
            internal_server_error Write "Initializing authentication store"
              KV.pp_write_error
              (KV.set b.kv a_v_key a_v_value)
            >>= fun () ->
            let key_store = Encrypted_store.v Key ~key:key_store_key t.kv in
            let k_v_key, k_v_value =
              Encrypted_store.prepare_set key_store Version.filename
                Version.(to_string Version.Current.key_store)
            in
            internal_server_error Write "Initializing key store"
              KV.pp_write_error
              (KV.set b.kv k_v_key k_v_value)
            >>= fun () ->
            (* Initializing the namespace store is also done on the fly if
               unlocking an old store without namespaces, in
               Encrypted_store.unlock *)
            let namespace_store =
              Encrypted_store.v Namespace ~key:namespace_store_key t.kv
            in
            let n_v_key, n_v_value =
              Encrypted_store.prepare_set namespace_store Version.filename
                Version.(to_string Version.Current.namespace_store)
            in
            internal_server_error Write "Initializing namespace store"
              KV.pp_write_error
              (KV.set b.kv n_v_key n_v_value)
            >>= fun () ->
            let keys =
              {
                domain_key;
                auth_store = User_store.connect auth_store;
                key_store = Key_store.connect key_store;
                namespace_store = Namespace_store.connect namespace_store;
              }
            in
            t.state <- Operational keys;
            let admin_k, admin_v =
              let name = "admin" in
              let admin =
                User.prepare_user ~name ~passphrase:admin ~role:`Administrator
              in
              let value = Yojson.Safe.to_string (User_info.to_yojson admin) in
              Encrypted_store.prepare_set auth_store (Mirage_kv.Key.v name)
                value
            in
            internal_server_error Write "Write Administrator user"
              KV.pp_write_error
              (KV.set b.kv admin_k admin_v)
            >>= fun () ->
            let enc_dk =
              encrypt_with_pass_key domain_key ~pass_key:unlock_key
            in
            let encryption_key = t.device_key in
            let domain_store = Domain_key_store.connect b.kv b.device_id in
            internal_server_error Write "Write passphrase domain key"
              KV.pp_write_error
              (Domain_key_store.set domain_store Attended ~encryption_key enc_dk)
            >>= fun () ->
            internal_server_error Write "Write unlock-salt"
              Config_store.pp_write_error
              (Config_store.set b Unlock_salt unlock_salt)
            >>= fun () ->
            let time = Option.get Ptime.(add_span time (diff (now ()) start)) in
            let time_ms = Some (ptime_to_ms_int64 time) in
            Config.set_local_config ~time_ms t))

  module System = struct
    let system_info t = t.system_info

    let reboot t =
      let open Lwt.Infix in
      Key.dump_keys t >>= fun () -> Lwt_mvar.put t.mbox Reboot

    let shutdown t =
      let open Lwt.Infix in
      Key.dump_keys t >>= fun () -> Lwt_mvar.put t.mbox Shutdown

    let factory_reset t = Lwt_mvar.put t.mbox Factory_reset

    let decode_joiner_kit ~backup_passphrase s =
      (* this should not error: checked by Json before *)
      let map_error adata = function
        | Error `Insufficient_data ->
            Error
              (Bad_request, "Could not decrypt " ^ adata ^ ": truncated data")
        | Error `Not_authenticated ->
            Error
              ( Bad_request,
                "Could not decrypt " ^ adata ^ ": invalid passphrase" )
        | Ok x -> Ok x
      in
      let** joiner_kit =
        Base64.decode_exn s |> Yojson.Safe.from_string
        |> Json.joiner_kit_of_yojson
        |> Result.map_error (fun e -> (Bad_request, e))
        |> Lwt.return
      in
      let** backup_salt =
        joiner_kit.backup_salt |> Base64.decode
        |> Result.map_error (fun (`Msg _) ->
            (Bad_request, "invalid backup salt"))
        |> Lwt.return
      in
      let** unlock_salt_encrypted =
        joiner_kit.unlock_salt |> Base64.decode
        |> Result.map_error (fun (`Msg _) ->
            (Bad_request, "invalid unlock salt"))
        |> Lwt.return
      in
      let** locked_domain_key_encrypted =
        joiner_kit.locked_domain_key |> Base64.decode
        |> Result.map_error (fun (`Msg _) ->
            (Bad_request, "invalid locked key"))
        |> Lwt.return
      in
      let backup_key =
        Crypto.key_of_passphrase ~salt:backup_salt backup_passphrase
        |> Crypto.GCM.of_secret
      in
      let** unlock_salt =
        Crypto.decrypt ~key:backup_key ~adata:"unlock-salt"
          unlock_salt_encrypted
        |> map_error "unlock-salt" |> Lwt.return
      in
      let** locked_domain_key =
        Crypto.decrypt ~key:backup_key ~adata:"domain-key"
          locked_domain_key_encrypted
        |> map_error "domain-key" |> Lwt.return
      in
      Lwt_result.return (unlock_salt, locked_domain_key)

    let is_learner t =
      let* members_result = KV.Cluster.member_list t.kv in
      match (Cluster.my_id t.kv, members_result) with
      | _, Error (`Precondition_failed _) -> Lwt_result.return true
      | _, Error (`Cluster_error msg) ->
          Lwt_result.fail (Internal_server_error, "etcd error: " ^ msg)
      | None, _ -> Lwt_result.return false (* unit test mode *)
      | Some id, Ok members -> (
          match List.find_opt (fun m -> m.Cluster.id = id) members with
          | None ->
              Lwt_result.fail
                (Internal_server_error, "Cannot find myself in the member list")
          | Some self -> Lwt_result.return self.learner)

    let rec wait_promote t =
      let** learner = is_learner t in
      if learner then
        let* () = Mirage_sleep.ns (Duration.of_ms 100) in
        (wait_promote [@tailcall]) t
      else Lwt_result.return ()

    let join_cluster t (join_req : Json.join_req) =
      (* parse the join request *)
      let** backup_passphrase =
        join_req.backup_passphrase
        |> Option.to_result
             ~none:(Internal_server_error, "missing backup passphrase")
        |> Lwt.return
      in
      let** unlock_salt, locked_domain_key =
        decode_joiner_kit ~backup_passphrase join_req.joiner_kit
      in
      (* set our name to our device ID, since that's what the platform will use *)
      let members =
        List.map
          (fun (m : Json.join_req_member) ->
            if m.name = "" then { m with name = t.system_info.deviceId } else m)
          join_req.members
      in
      (* TODO check if our own peer URLs match with how the network is
         configured *)
      with_write_lock (fun () ->
          (* refuse to join if CA is not set *)
          let** () = Cluster.assert_cluster_ca_installed t in
          (* ensure local cache is up to date *)
          let** () = Config.set_local_config t in
          (* backup local config to restore after join *)
          let** config_backup =
            internal_server_error Read "Backup local config store"
              Config_store.pp_error
              (Config_store.backup_local_config t.config_store)
          in
          (* Disable unattended boot if on, since it would fail for a new domain *)
          (match config_backup.unattended_boot with
          | Some true ->
              Log.warn (fun m ->
                  m
                    "disabling unattended boot, as the stored key would not be \
                     valid for the new domain")
          | _ -> ());
          let config_backup =
            { config_backup with unattended_boot = Some false }
          in
          (* to pass multiple peer urls for the same node, etcd simply expects
         to pass name=url multiple times *)
          let peers =
            List.map
              (fun (p : Json.join_req_member) ->
                List.map (fun url -> (`Name p.name, `Url url)) p.urls)
              members
            |> List.concat
          in
          let print_peer fmt (`Name name, `Url url) =
            Fmt.pf fmt "%s=%s" name url
          in
          let initial_cluster =
            Fmt.str "%a" (Fmt.list ~sep:Fmt.(const string ",") print_peer) peers
          in
          (* make the jump ! this will erase all local etcd data and restart
         etcd in join mode *)
          Log.warn (fun m -> m "now erasing all data and joining cluster!");
          let** () =
            Lwt_mvar.put t.mbox (Join_cluster initial_cluster) |> Lwt_result.ok
          in
          (match t.state with
          | Operational v ->
              User_store.clear_cache v.auth_store;
              Key_store.clear_cache v.key_store;
              Namespace_store.clear_cache v.namespace_store
          | _ -> assert false);
          let** () =
            Lwt_mvar.take t.res_mbox
            |> Lwt_result.map_error (fun msg ->
                Log.err (fun m -> m "joining cluster failed: %s" msg);
                (Bad_request, "joining cluster failed: " ^ msg))
            |> Lwt_result.map ignore
          in
          (* we are now on the other side *)
          (* write operations will only work after we are no longer in learner mode *)
          Logs.info (fun m ->
              m "Waiting for node promotion (exit learner mode)");
          let** () = wait_promote t in
          Logs.info (fun m -> m "Node has been promoted, finishing join");
          let** version =
            internal_server_error Read "Fetch version after join"
              Config_store.pp_error
              (Config_store.get t.config_store Version)
          in
          let** () =
            if version = Version.V1 then Lwt_result.return ()
            else
              Lwt.return
                (Error
                   ( Internal_server_error,
                     "joined cluster is not V1, refusing to continue" ))
          in
          (* restore local config backup in our directory *)
          let** () =
            internal_server_error Write "Restore local config"
              Config_store.pp_write_error
              (Config_store.restore_local_config t.config_store config_backup)
          in
          (* use unlock salt and locked domain key retrieved from joiner kit *)
          let** () =
            internal_server_error Write "Override unlock salt"
              Config_store.pp_write_error
              (Config_store.set t.config_store Unlock_salt unlock_salt)
          in
          let domain_store =
            Domain_key_store.connect t.kv t.system_info.deviceId
          in
          let encryption_key = t.device_key in
          let** () =
            internal_server_error Write "Write locked domain key"
              KV.pp_write_error
              (Domain_key_store.set domain_store Attended ~encryption_key
                 locked_domain_key)
          in
          Log.info (fun m -> m "joining cluster OK! locking now");
          KV.clear_watches t.kv;
          let** new_state =
            boot_config_store ~cache_settings:t.cache_settings t.config_store
              t.device_key
          in
          t.state <- new_state;
          Lwt_result.return ())

    type stream_buffer = {
      stream : string Lwt_stream.t;
      mutable buf : string option;
    }

    let sb_of_stream stream = { stream; buf = None }

    let sb_is_empty sb =
      if sb.buf != None then Lwt.return false else Lwt_stream.is_empty sb.stream

    let sb_consume_buf sb =
      if sb.buf != None then (
        let buf = sb.buf in
        sb.buf <- None;
        buf)
      else None

    let sb_get sb =
      match sb_consume_buf sb with
      | None -> Lwt_stream.get sb.stream
      | x -> Lwt.return x

    let sb_fold f sb acc =
      let* acc =
        match sb_consume_buf sb with
        | None -> Lwt.return acc
        | Some buf -> f buf acc
      in
      Lwt_stream.fold_s f sb.stream acc

    let sb_read_n sb n =
      let buffer = Buffer.create n in
      let rec read () =
        let open Lwt.Infix in
        sb_get sb >>= function
        | None -> Lwt.return_error (Bad_request, "Unexpected end of data")
        | Some chunk ->
            let needed = n - Buffer.length buffer in
            let chunk_len = String.length chunk in
            if needed > chunk_len then (
              Buffer.add_string buffer chunk;
              (read [@tailcall]) ())
            else (
              Buffer.add_substring buffer chunk 0 needed;
              if chunk_len - needed > 0 then
                sb.buf <- Some (String.sub chunk needed (chunk_len - needed));
              let result = Buffer.contents buffer in
              Lwt.return_ok result)
      in
      read ()

    let decode_length data =
      let byte = String.get_uint8 data 0 in
      let len = String.get_uint16_be data 1 in
      (byte lsl 16) + len

    let get_length stream =
      let open Lwt_result.Infix in
      sb_read_n stream 3 >|= decode_length

    let get_field s =
      let open Lwt_result.Infix in
      get_length s >>= sb_read_n s

    let prefix_len s =
      let len_buf = Bytes.create 3 in
      let length = String.length s in
      assert (length < 1 lsl 24);
      (* TODO *)
      Bytes.set_uint8 len_buf 0 (length lsr 16);
      Bytes.set_uint16_be len_buf 1 (length land 0xffff);
      Bytes.unsafe_to_string len_buf ^ s

    module Hash = Digestif.SHA256

    let update_mutex = Lwt_mutex.create ()
    let update_header = "_NETHSM_UPDATE_\x00"

    let update t stream =
      match t.has_changes with
      | Some _ -> Lwt.return (Error (Conflict, "Update already in progress."))
      | None ->
          Lwt_mutex.with_lock update_mutex (fun () ->
              let open Lwt_result.Infix in
              (* stream contains:
                 - header '_NETHSM_UPDATE_\x00'
                 - signature (hash of the rest) §
                 - changelog §
                 - version number §
                 - 32bit size (in blocks of 512 bytes)
                 - software image,
                 §: prefixed by 4 byte length *)
              let sb = sb_of_stream stream in
              sb_read_n sb 16 >>= fun header ->
              (if header = update_header then Lwt.return_ok ()
               else Lwt.return_error (Bad_request, "Invalid update file"))
              >>= fun () ->
              get_field sb >>= fun signature ->
              let hash = Hash.empty in
              get_field sb >>= fun changes ->
              let hash = Hash.feed_string hash (prefix_len changes) in
              get_field sb >>= fun version ->
              Lwt.return (version_of_string version) >>= fun version' ->
              let hash = Hash.feed_string hash (prefix_len version) in
              sb_read_n sb 4 >>= fun blockss ->
              let blocks =
                Option.get
                  (Int32.unsigned_to_int (String.get_int32_be blockss 0))
              in
              let hash = Hash.feed_string hash blockss in
              let bytes = 512 * blocks in
              let platform_stream, pushf = Lwt_stream.create () in
              Lwt_result.ok
                (Lwt_mvar.put t.mbox (Update (blocks, platform_stream)))
              >>= fun () ->
              sb_fold
                (fun chunk acc ->
                  match acc with
                  | Error e -> Lwt.return (Error e)
                  | Ok (left, hash) ->
                      let left = left - String.length chunk in
                      let hash = Hash.feed_string hash chunk in
                      pushf (Some chunk);
                      Lwt.return @@ Ok (left, hash))
                sb
                (Ok (bytes, hash))
              >>= fun (left, hash) ->
              pushf None;
              (let open Lwt.Infix in
               Lwt_mvar.take t.res_mbox >|= function
               | Ok _ -> Ok ()
               | Error msg ->
                   Log.warn (fun m ->
                       m "during update, platform reported %s" msg);
                   Error (Bad_request, "update failed: " ^ msg))
              >>= fun () ->
              Lwt.return
                (if left = 0 then Ok ()
                 else Error (Bad_request, "unexpected end of data"))
              >>= fun () ->
              let final_hash = Hash.(get hash |> to_raw_string) in
              if
                Mirage_crypto_pk.Rsa.PKCS1.verify
                  ~hashp:(function `SHA256 -> true | _ -> false)
                  ~key:t.software_update_key ~signature (`Digest final_hash)
              then
                let current = t.system_info.softwareVersion in
                if version_is_upgrade ~current ~update:version' then (
                  (* store changelog *)
                  t.has_changes <- Some changes;
                  Lwt.return (Ok changes))
                else
                  Lwt.return
                    (Error (Conflict, "Software version downgrade not allowed."))
              else
                Lwt.return
                  (Error (Bad_request, "Signature check of update image failed.")))

    let commit_update t =
      let open Lwt.Infix in
      match t.has_changes with
      | None ->
          Lwt.return
            (Error
               ( Precondition_failed,
                 "No update available. Please upload a system image to \
                  /system/update." ))
      | Some _changes -> (
          Lwt_mvar.put t.mbox Commit_update >>= fun () ->
          Lwt_mvar.take t.res_mbox >>= function
          | Ok _ -> Lwt_mvar.put t.mbox Reboot >|= fun () -> Ok ()
          | Error msg ->
              Log.warn (fun m -> m "commit of update failed %s" msg);
              Lwt.return (Error (Bad_request, "commit failed: " ^ msg)))

    let cancel_update t =
      match t.has_changes with
      | None ->
          Error
            ( Precondition_failed,
              "No update available. Please upload a system image to \
               /system/update." )
      | Some _changes ->
          t.has_changes <- None;
          Ok ()

    (* the backup format is at the moment:
       - header "_NETHSM_BACKUP_" + 1 byte version
       - length of salt (encoded in 3 bytes); salt
       - length of ...; AES-GCM encrypted version [adata = backup-version]
       - length of ...; passphrase encrypted domain key
       - (IN VERSION 1 ONLY) length of ...; device ID of the HSM creating the backup
       - (IN VERSION 1 ONLY) length of ...; config store key of the HSM creating the backup
       - list of K-V entries in the store, each being:
         - length of encrypted-k-v; AES GCM (length of key; key; data) [adata = backup]
       - (IN VERSION 1 ONLY) end delimiter of the above list: 0x000000 (to be parsed as the length)
       - (IN VERSION 1 ONLY) "_NETHSM_BACKUP_END_" (cleartext)
         *)

    let backup_header = "_NETHSM_BACKUP_"
    let backup_trailer = "_NETHSM_BACKUP_END_"
    let backup_version_v0 = Char.chr 0
    let backup_version_v1 = Char.chr 1

    let rec backup_directory kv push backup_key path =
      let open Lwt.Infix in
      KV.list kv path >>= function
      | Error e ->
          Log.err (fun m ->
              m "Error %a while listing path %a during backup." KV.pp_error e
                Mirage_kv.Key.pp path);
          Lwt.return_unit
      | Ok entries ->
          (* for each key, retrieve value and call push *)
          Lwt_list.iter_s
            (fun (key, kind) ->
              match kind with
              | `Value -> (
                  KV.get kv key >|= function
                  | Ok data ->
                      let key_str = Mirage_kv.Key.to_string key in
                      let data = prefix_len key_str ^ data in
                      let adata = "backup" in
                      let encrypted_data =
                        Crypto.encrypt Mirage_crypto_rng.generate
                          ~key:backup_key ~adata data
                      in
                      push (Some (prefix_len encrypted_data))
                  | Error e ->
                      Log.err (fun m ->
                          m "Error %a while retrieving value %a during backup."
                            KV.pp_error e Mirage_kv.Key.pp key))
              | `Dictionary -> backup_directory kv push backup_key key)
            entries

    let backup t push =
      let open Lwt.Infix in
      Config_store.get_opt t.config_store Backup_key >>= function
      | Error e ->
          Log.err (fun m ->
              m "Error %a while reading backup key." Config_store.pp_error e);
          Lwt.return (Error (Internal_server_error, "Corrupted database."))
      | Ok None ->
          Lwt.return
            (Error
               ( Precondition_failed,
                 "Please configure backup key before doing a backup." ))
      | Ok (Some backup_key) -> (
          (* iterate over keys in KV store *)
          let backup_key' = Crypto.GCM.of_secret backup_key in
          Config_store.get t.config_store Backup_salt >>= function
          | Error e ->
              Log.err (fun m ->
                  m "error %a while reading backup salt" Config_store.pp_error e);
              Lwt.return (Error (Internal_server_error, "Corrupted database."))
          | Ok backup_salt -> (
              let version_str = String.make 1 backup_version_v1 in
              push (Some (backup_header ^ version_str));
              push (Some (prefix_len backup_salt));
              let encrypted_version =
                let adata = "backup-version" in
                Crypto.encrypt Mirage_crypto_rng.generate ~key:backup_key'
                  ~adata version_str
              in
              push (Some (prefix_len encrypted_version));
              let encryption_key = t.device_key in
              let domain_store =
                Domain_key_store.connect t.kv t.system_info.deviceId
              in
              Domain_key_store.get domain_store Attended ~encryption_key
              >>= function
              | Error e ->
                  Log.err (fun m ->
                      m "error %a while reading attended domain key"
                        Config_store.pp_error e);
                  Lwt.return
                    (Error (Internal_server_error, "Corrupted database."))
              | Ok locked_domkey ->
                  let encrypted_domkey =
                    let adata = "domain-key" in
                    Crypto.encrypt Mirage_crypto_rng.generate ~key:backup_key'
                      ~adata locked_domkey
                  in
                  push (Some (prefix_len encrypted_domkey));
                  let device_id = t.system_info.deviceId in
                  let encrypted_device_id =
                    let adata = "backup-device-id" in
                    Crypto.encrypt Mirage_crypto_rng.generate ~key:backup_key'
                      ~adata device_id
                  in
                  push (Some (prefix_len encrypted_device_id));
                  let config_store_key = t.config_store.config_device_key in
                  let encrypted_store_key =
                    let adata = "backup-config-store-key" in
                    Crypto.encrypt Mirage_crypto_rng.generate ~key:backup_key'
                      ~adata config_store_key
                  in
                  push (Some (prefix_len encrypted_store_key));
                  backup_directory t.kv push backup_key' Mirage_kv.Key.empty
                  >|= fun () ->
                  (* end delimiter for the KV list *)
                  push (Some "\x00\x00\x00");
                  push (Some backup_trailer);
                  push None;
                  Ok ()))

    let decode_value = get_field

    let split_kv data =
      (* len:key len:value *)
      let msg =
        "Missing length field in backup data. Backup not readable, try another \
         one."
      in
      let key_len = decode_length data in
      if String.length data < key_len + 3 then Error (Bad_request, msg)
      else
        let key = String.sub data 3 key_len in
        let val_start = 3 + key_len in
        let value =
          String.sub data val_start (String.length data - val_start)
        in
        Ok (key, value)

    let decrypt_backup ~key ~adata data =
      Lwt.return
      @@
      match Crypto.decrypt ~key ~adata data with
      | Error `Insufficient_data ->
          Error
            ( Bad_request,
              "Could not decrypt " ^ adata
              ^ ". Backup incomplete, try another one." )
      | Error `Not_authenticated ->
          Error
            ( Bad_request,
              "Could not decrypt " ^ adata
              ^ ", authentication failed. Is the passphrase correct?" )
      | Ok x -> Ok x

    exception End_of_kv_entries

    let read_and_decrypt stream key =
      let** len = get_length stream in
      (* should only happen in V1 *)
      if len = 0 then raise End_of_kv_entries
      else
        let** encrypted_data = sb_read_n stream len in
        let adata = "backup" in
        let** kv = decrypt_backup ~key ~adata encrypted_data in
        let** kv = Lwt.return @@ split_kv kv in
        Lwt.return_ok kv

    (* runs the function while the stream has items *)
    let stream_while stream fn =
      let rec go () =
        let* empty = sb_is_empty stream in
        if empty then Lwt.return_ok ()
        else
          let** () = fn stream in
          (go [@tailcall]) ()
      in
      go ()

    module KeySet = Set.Make (Mirage_kv.Key)

    (* this restores a key from an old backup where domain and config stores
       were still global. Migrations will be applied later to conform to the new
       store version *)
    let restore_key_v0 ~device_id ~is_operational ~backup_keys ~key ~kv stream =
      (* decrypt KV data *)
      let** k, v = read_and_decrypt stream key in
      let key = Mirage_kv.Key.v k in
      if is_operational then backup_keys := KeySet.add key !backup_keys;
      let is_config_key k =
        Mirage_kv.Key.equal key
          Config_store.(key_path' ~migration_in_progress:true ~device_id k)
      in
      let should_restore_key =
        (not is_operational)
        || Option.is_some (Encrypted_store.slot_of_key key)
        || is_config_key Unlock_salt || is_config_key Backup_key
        || is_config_key Backup_salt
      in
      if should_restore_key then
        let** () =
          internal_server_error Write "restoring backup (writing to KV)"
            KV.pp_write_error (KV.set kv key v)
        in
        Lwt_result.return ()
      else Lwt_result.return ()

    (* this restores a key from a modern backup, with the knowledge of which
       device ID was used to create the backup *)
    let restore_key_v1 ~backup_device_id ~is_operational ~backup_keys ~key ~kv
        stream =
      (* decrypt KV data *)
      let** k, v = read_and_decrypt stream key in
      let key = Mirage_kv.Key.v k in
      if is_operational then backup_keys := KeySet.add key !backup_keys;
      let is_config_key k =
        Mirage_kv.Key.equal key
          Config_store.(
            key_path' ~migration_in_progress:false ~device_id:backup_device_id k)
      in
      (* ignore local key that's for another device id *)
      let is_global, is_from_backup_device =
        match Mirage_kv.Key.segments key with
        | "local" :: id :: _ when String.equal backup_device_id id ->
            (false, true)
        | "local" :: _ :: _ -> (false, false)
        | _ -> (true, false)
      in
      let should_restore_key =
        ((not is_operational) && (is_global || is_from_backup_device))
        || Option.is_some (Encrypted_store.slot_of_key key)
        || is_config_key Config_store.Unlock_salt
        || is_config_key Config_store.Backup_key
        || is_config_key Config_store.Backup_salt
        || is_config_key Config_store.Cluster_CA
      in
      if should_restore_key then
        let** () =
          internal_server_error Write "restoring backup (writing to KV)"
            KV.pp_write_error (KV.set kv key v)
        in
        Lwt_result.return ()
      else Lwt_result.return ()

    let rec list_keys_rec ~kv prefix =
      let open Lwt_result.Infix in
      KV.list kv prefix >>= fun entries ->
      Lwt_list.fold_left_s
        (function
          | Error e -> fun _ -> Lwt_result.fail e
          | Ok acc -> (
              function
              | key, `Value -> Lwt_result.return (key :: acc)
              | prefix, `Dictionary ->
                  list_keys_rec ~kv prefix >>= fun subkeys ->
                  Lwt_result.return (subkeys @ acc)))
        (Ok []) entries

    let remove_extra_keys ~config_store ~kv backup_keys =
      let auth_prefix = Encrypted_store.prefix_of_slot Authentication in
      let** auth_keys =
        internal_server_error Read "restoring backup (listing keys)" KV.pp_error
          (list_keys_rec ~kv auth_prefix)
      in
      let key_prefix = Encrypted_store.prefix_of_slot Key in
      let** key_keys =
        internal_server_error Read "restoring backup (listing keys)" KV.pp_error
          (list_keys_rec ~kv key_prefix)
      in
      let ns_prefix = Encrypted_store.prefix_of_slot Namespace in
      let** ns_keys =
        internal_server_error Read "restoring backup (listing keys)" KV.pp_error
          (list_keys_rec ~kv ns_prefix)
      in
      let exists_config k =
        internal_server_error Read "restoring backup (looking for config)"
          Config_store.pp_error
          (Config_store.exists config_store k)
      in
      let** exists_bk = exists_config Backup_key in
      let** exists_bs = exists_config Backup_salt in
      let** exists_ca = exists_config Cluster_CA in
      let path k = Config_store.key_path config_store k in
      let keys =
        auth_keys @ key_keys @ ns_keys
        @ (if exists_bk then [ path Backup_key ] else [])
        @ (if exists_bs then [ path Backup_salt ] else [])
        @ if exists_ca then [ path Cluster_CA ] else []
      in
      List.filter_map
        (fun key ->
          if not (KeySet.mem key backup_keys) then (
            Log.debug (fun f -> f "removing: %a\n%!" Mirage_kv.Key.pp key);
            Some key)
          else None)
        keys
      |> Lwt_list.fold_left_s
           (fun r k ->
             match r with
             | Error _ -> Lwt.return r
             | Ok () ->
                 internal_server_error Write
                   "restoring backup (removing keys from KV)" KV.pp_write_error
                   (KV.remove kv k))
           (Ok ())

    let apply_config_and_domain_migrations ?(partial = false) ~config_store kv
        ~device_id stored_version =
      let open Lwt_result.Infix in
      match
        Version.(compare Current.config_and_domain_store stored_version)
      with
      | `Equal -> Lwt_result.return ()
      | `Smaller ->
          let msg =
            "store has higher version than software, please update software \
             version"
          in
          Lwt.return (Error (`Msg msg))
      | `Greater ->
          (* here's the place to embed migration code, at least for the
             configuration and domain stores *)
          Logs.info (fun f -> f "Applying migrations.");
          lwt_error_to_msg ~pp_error:Config_store.pp_write_error
            (Config_store.migrate_v0_v1 ~partial config_store)
          >>= fun deferred ->
          (if not partial then
             lwt_error_to_msg ~pp_error:Config_store.pp_error
               Domain_key_store.(migrate_v0_v1 (connect kv device_id))
           else Lwt_result.return ())
          >|= fun () ->
          Log.info (fun m -> m "Migration done (%d deferred)" deferred)

    let restore t json stream =
      let sb = sb_of_stream stream in
      let open Lwt.Infix in
      let start_ns = Mirage_mtime.elapsed_ns () in
      let is_operational =
        match t.state with Operational _ -> true | _ -> false
      in
      let device_id = t.system_info.deviceId in
      let** new_time, backup_passphrase_opt =
        match Json.decode_restore_req json with
        | Error e -> Lwt.return_error (Bad_request, e)
        | Ok x -> Lwt.return_ok x
      in
      let** header = sb_read_n sb (String.length backup_header + 1) in
      let** () =
        Lwt.return
        @@
        if String.(equal (sub header 0 (length backup_header)) backup_header)
        then Ok ()
        else Error (Bad_request, "Not a NetHSM backup file")
      in
      let version = String.(get header (length backup_header)) in
      let handled_versions = [ backup_version_v0; backup_version_v1 ] in
      let** () =
        Lwt.return
        @@
        match version with
        | x when List.mem x handled_versions -> Ok ()
        | _ ->
            let msg =
              Printf.sprintf
                "Version mismatch on restore, provided backup version is %d, \
                 server expects one of [%s]"
                (Char.code version)
                (List.map Char.code handled_versions
                |> List.fold_left (fun acc c -> acc ^ " " ^ string_of_int c) ""
                )
            in
            Error (Bad_request, msg)
      in
      let** salt = decode_value sb in
      let** backup_key =
        match backup_passphrase_opt with
        | None ->
            let** salt' =
              if is_operational then
                internal_server_error Read "Read backup salt"
                  Config_store.pp_error
                  (Config_store.get_opt t.config_store Backup_salt)
              else Lwt.return_ok None
            in
            if Some salt = salt' then
              internal_server_error Read "Read backup key" Config_store.pp_error
                (Config_store.get t.config_store Backup_key)
            else Lwt.return_error (Bad_request, "No backupPassphrase provided")
        | Some backup_passphrase ->
            Lwt.return_ok @@ Crypto.key_of_passphrase ~salt backup_passphrase
      in
      let key = Crypto.GCM.of_secret backup_key in
      let** version_int = decode_value sb in
      let adata = "backup-version" in
      let** version_int = decrypt_backup ~key ~adata version_int in
      let** () =
        Lwt.return
        @@
        if version = String.get version_int 0 then Ok ()
        else Error (Bad_request, "Internal and external version mismatch.")
      in
      let** encrypted_domain_key = decode_value sb in
      let adata = "domain-key" in
      let** locked_domain_key =
        decrypt_backup ~key ~adata encrypted_domain_key
      in
      (* if this is a V1 backup, extract the backup device ID and store key it contains *)
      let** v1_data =
        if version = backup_version_v1 then
          let** encrypted_backup_device_id = decode_value sb in
          let adata = "backup-device-id" in
          let** backup_device_id =
            decrypt_backup ~key ~adata encrypted_backup_device_id
          in
          let** encrypted_backup_config_key = decode_value sb in
          let adata = "backup-config-store-key" in
          let** backup_config_key =
            decrypt_backup ~key ~adata encrypted_backup_config_key
          in
          Lwt_result.return (Some (backup_device_id, backup_config_key))
        else Lwt_result.return None
      in
      (* when the mode is operational, we have to clear
         user and keys that are not in the backup. *)
      let backup_keys = ref KeySet.empty in
      let** _acquire_global_lock =
        (internal_server_error Read "Read backup key"
           Config_store.pp_write_error)
          (Config_store.set t.config_store Restore_in_progress ())
      in
      with_write_lock (fun () ->
          let** _read_kv_entries =
            KV.batch t.kv (fun b ->
                let restore_f =
                  match v1_data with
                  | None ->
                      restore_key_v0 ~device_id ~is_operational ~backup_keys
                        ~key ~kv:b
                  | Some (backup_device_id, _) ->
                      restore_key_v1 ~backup_device_id ~is_operational
                        ~backup_keys ~key ~kv:b
                in
                (* while the stream has content (V0)
                   or until we meet the end of list marker (V1) *)
                Lwt.catch
                  (fun () -> stream_while sb restore_f)
                  (function
                    | End_of_kv_entries -> Lwt_result.return ()
                    | exn -> Lwt.reraise exn))
          in

          let** is_backup_truncated =
            if Option.is_some v1_data then
              let** trailer = sb_read_n sb (String.length backup_trailer) in
              Lwt_result.return (not (String.equal trailer backup_trailer))
            else Lwt_result.return false
          in

          if is_backup_truncated then
            Logs.err (fun f ->
                f
                  "Backup file is truncated! Finishing the restore anyway with \
                   the keys we have to avoid a fully corrupted state");

          let** _move_domain_key =
            match v1_data with
            | Some (backup_device_id, _) when not is_operational ->
                internal_server_error Write "Move domain key" KV.pp_write_error
                  (Domain_key_store.move_id t.kv ~from_id:backup_device_id
                     ~to_id:device_id)
            | _ -> Lwt_result.return ()
          in

          (* - domain migrations must be applied *BEFORE* potentially rewriting
               the domain key
             - config migrations can be applied any time before booting the
               config store, since migrating configs is mutually exclusive with
               re-encrypting configs
          *)
          let** _apply_config_domain_migrations =
            let** migrate_from_version, partial =
              if is_operational then
                (* partial restore: by definition the stored version is the most
                   current one, but we must apply partial migrations if
                   restoring from a V0 backup. In particular, the unlock salt
                   must be migrated. *)
                let version =
                  match v1_data with Some _ -> Version.V1 | None -> Version.V0
                in
                Lwt_result.return (version, true)
              else
                (* full restore: we must have restored a /config/version key just now *)
                let** stored_version =
                  internal_server_error Read "Get version" Config_store.pp_error
                    (Config_store.get t.config_store Config_store.Version)
                in
                Lwt_result.return (stored_version, false)
            in
            apply_config_and_domain_migrations ~config_store:t.config_store t.kv
              ~partial ~device_id:t.system_info.deviceId migrate_from_version
            |> Lwt_result.map_error (fun (`Msg msg) ->
                ( Bad_request,
                  Fmt.str "could not apply migrations to old backup: %s" msg ))
          in

          let** dk_rewritten =
            (* the domain key and/or device key might have changed if
               restored to a fresh or different device, so refresh the store
                *)
            let encryption_key = t.device_key in
            let open Lwt.Infix in
            let domain_store =
              Domain_key_store.connect t.kv t.system_info.deviceId
            in
            let** dk_still_valid =
              (* there are 2 cases, where the stored domain key is valid:
                 1. the Domain Key Store has been restored during a full restore
                    from a backup created on the same device (same Device Key)
                 2. after operational restore from a backup with same Domain
                    Key and Unlock Passphrase as the current one
              *)
              Domain_key_store.get domain_store Attended ~encryption_key
              >>= function
              | Ok old_locked_domain_key
                when String.equal locked_domain_key old_locked_domain_key ->
                  Lwt_result.return true
              | Ok _ ->
                  Log.info (fun m -> m "Domain Key changed.");
                  Lwt_result.return false
              | Error _ ->
                  Log.info (fun m -> m "Device Key changed.");
                  Lwt_result.return false
            in
            if not dk_still_valid then (
              Log.info (fun m -> m "Rewriting stored Domain Key.");
              let** () =
                internal_server_error Write "Write locked domain key"
                  KV.pp_write_error
                  (Domain_key_store.set domain_store Attended ~encryption_key
                     locked_domain_key)
              in
              let** () =
                if is_operational then
                  let** unattended_on = Config.unattended_boot t in
                  if unattended_on then (
                    Log.info (fun m ->
                        m
                          "Disabling unattended boot since domain key might \
                           have changed");
                    Config.set_unattended_boot' t None)
                  else Lwt_result.return ()
                else Lwt_result.return ()
              in
              Lwt_result.return true)
            else Lwt_result.return false
          in

          let** _remove_extra_keys =
            KV.batch t.kv (fun b ->
                if is_operational && not is_backup_truncated then
                  (* we remove keys and users that not present in the backup.
                     if namespace store is not present in backup, the current
                     one will be emptied (all namespaces deleted) but will stay
                     provisioned. *)
                  remove_extra_keys ~config_store:t.config_store ~kv:b
                    !backup_keys
                else Lwt_result.return ())
          in

          (* after a full restore, (part of) the config store will be encrypted with
             the config store of the backup device, we want to re-encrypt it
             with our own *)
          let** _reencrypt_local_configs =
            match v1_data with
            | None -> Lwt_result.return ()
            | Some (backup_device_id, backup_config_key) ->
                let is_same_device = String.equal backup_device_id device_id in
                let is_same_devkey =
                  Eqaf.equal backup_config_key t.config_store.config_device_key
                in
                if is_same_device && is_same_devkey then (
                  Logs.info (fun f -> f "no config re-encrypt needed");
                  Lwt_result.return ())
                else (
                  if not is_same_device then
                    Logs.info (fun f ->
                        f
                          "different device: importing + re-encrypting local \
                           configs from device %s"
                          backup_device_id)
                  else
                    Logs.info (fun f ->
                        f "device has been reset: re-encrypting local configs");
                  (* this store will read/write with the backed-up key *)
                  let backup_config_store =
                    {
                      t.config_store with
                      device_id = backup_device_id;
                      config_device_key = backup_config_key;
                    }
                  in
                  let** config_values =
                    Config_store.backup_local_config ~partial:is_operational
                      backup_config_store
                  in
                  let** () =
                    if not (String.equal backup_device_id device_id) then (
                      Logs.info (fun f ->
                          f
                            "different device: removing all /local/%s/config \
                             keys before writing in /local/%s/config"
                            backup_device_id device_id);
                      internal_server_error Write "Clear unrelated configs"
                        Config_store.pp_write_error
                        (Config_store.clear_local_config backup_config_store))
                    else Lwt_result.return ()
                  in
                  internal_server_error Write "Re-encrypt local configs"
                    Config_store.pp_write_error
                    (Config_store.restore_local_config t.config_store
                       config_values))
          in

          let** () =
            (* A deprecated time-offset key from the backup (a v0 backup is
               migrated into the local config above) is relative to the
               hardware clock of the machine the backup was taken on. Remove it
               so that it is not migrated to S-Platform at the next boot. *)
            let** present =
              internal_server_error Read "Read deprecated time-offset"
                Config_store.pp_error
                (Config_store.exists t.config_store
                   (Time_offset [@ocaml.warning "-3"]))
            in
            match present with
            | false -> Lwt_result.return ()
            | true ->
                internal_server_error Write "Remove deprecated time-offset"
                  Config_store.pp_write_error
                  (remove_deprecated_time_offset t.config_store)
          in

          let** () =
            if (not is_operational) || dk_rewritten then (
              (* If the restore was
                  - unprovisioned, or
                  - provisioned but with a new Domain Key
                 the end state after restore is locked.
                 if namespace store is not present in backup, it will be
                 provisioned here. *)
              let** new_state =
                boot_config_store
                  ~failed_unlock_known:
                    (Option.is_some t.failed_unlock_salt
                    && Option.is_some t.failed_unlock_digest)
                  ~cache_settings:t.cache_settings t.config_store t.device_key
              in
              t.state <- new_state;
              Lwt_result.return ())
            else Lwt_result.return ()
          in

          let** _set_state =
            (match t.state with
            | Operational v ->
                User_store.clear_cache v.auth_store;
                Key_store.clear_cache v.key_store;
                Namespace_store.clear_cache v.namespace_store
            | _ -> ());
            match new_time with
            | Some new_time ->
                (* new_time is the wall clock time at the start of the request;
                   add the time the restore took. *)
                let elapsed_ms =
                  Int64.(
                    div (sub (Mirage_mtime.elapsed_ns ()) start_ns) 1_000_000L)
                in
                let time_ms =
                  Some (Int64.add (ptime_to_ms_int64 new_time) elapsed_ms)
                in
                Config.set_local_config ~time_ms t
            | None -> Lwt.return_ok ()
          in
          if is_backup_truncated then
            Lwt_result.fail
              ( Bad_request,
                "The backup file was truncated. Present keys were still \
                 restored." )
          else Lwt_result.return ())
      >>= fun restore_result ->
      let** () =
        internal_server_error Write "Unlock restore lock"
          Config_store.pp_write_error
          (Config_store.remove t.config_store Restore_in_progress)
      in
      Lwt.return restore_result
  end
  (* module System *)

  let default_cache_settings =
    {
      Cached_store.cache_size = 256;
      refresh_delay_s = None;
      evict_delay_s = 1.;
    }

  let check_store_healthy store =
    let open Lwt.Infix in
    (* Don't fall into Failed state as soon as etcd is briefly unreachable at
       boot (e.g. it is still starting up). Retry the health check quickly for
       up to [!boot_timeout] before giving up, so a slow-starting etcd still
       results in a normal boot. *)
    let start = Mirage_mtime.elapsed_ns () in
    let rec wait_healthy () =
      KV.is_healthy store >>= function
      | true -> Lwt.return true
      | false ->
          if Int64.sub (Mirage_mtime.elapsed_ns ()) start >= !boot_timeout then
            Lwt.return false
          else Mirage_sleep.ns (Duration.of_ms 250) >>= wait_healthy
    in
    let* baseline_healthy = wait_healthy () in
    if not baseline_healthy then Lwt.return false
    else
      let ini = Mirage_kv.Key.v ".initialized" in
      KV.exists store ini >>= function
      | Ok None -> (
          KV.set store ini "" >>= function
          | Ok () -> Lwt.return true
          | Error e ->
              Log.err (fun m ->
                  m "couldn't write to store %a" KV.pp_write_error e);
              Lwt.return false)
      | Ok (Some _) -> Lwt.return true
      | Error e ->
          Log.err (fun m -> m "couldn't read from store %a" KV.pp_error e);
          Lwt.return false

  let boot_with_healthy_store ~(system_info : Json.system_info) ~cache_settings
      ~failed_unlock_known ~device_key ~kv ~config_store =
    let** version =
      lwt_error_to_msg ~pp_error:Config_store.pp_error
        (Config_store.get_opt config_store Version)
    in
    match version with
    | None ->
        (* uninitialized / unprovisioned device *)
        let state = Unprovisioned in
        let generate () =
          let priv = X509.Private_key.generate `P256 in
          let cert, key = generate_cert priv and chain = [] in
          (cert, chain, key)
        in
        let api = generate () in
        let cluster = generate () in
        Lwt_result.return (state, api, cluster)
    | Some version ->
        (* provisioned device, look at store to figure out state *)
        let** () =
          System.apply_config_and_domain_migrations ~config_store kv
            ~device_id:system_info.deviceId version
        in
        let** state =
          boot_config_store ~failed_unlock_known ~cache_settings config_store
            device_key
        in
        let** api = certificate_chain config_store API in
        let* cluster_opt =
          Config_store.get_opt config_store (Private_key Cluster)
        in
        let** cluster =
          if cluster_opt = Ok None then begin
            Logs.info (fun f ->
                f "missing cluster key/certificate, using API key/certificate");
            Lwt_result.return api
          end
          else certificate_chain config_store Cluster
        in
        Lwt_result.return (state, api, cluster)

  (* Before the S-Platform time sync stored the wall clock offset in
     the config store, relative to the raw hardware clock. Forward the resulting
     absolute time to S-Platform once and remove the key. *)
  let migrate_deprecated_time_offset t =
    let open Lwt.Infix in
    (* Runs after the caller (boot) has returned, so that the mailboxes
           are being handled when the time is sent to S-Platform. The absolute
           time is computed here, right before it is sent. *)
    let* () = Lwt.pause () in
    match t.state with
    | Failed _ ->
        (* no store; called again when it recovers *)
        Lwt.return_unit
    | _ -> (
        Config_store.get_opt t.config_store (Time_offset [@ocaml.warning "-3"])
        >>= function
        | Error e ->
            Log.warn (fun m ->
                m "failed to migrate time-offset config: %a"
                  Config_store.pp_error e);
            Lwt.return_unit
        | Ok None -> Lwt.return_unit
        | Ok (Some span) -> (
            let* () =
              remove_deprecated_time_offset t.config_store >|= function
              | Ok () -> ()
              | Error e ->
                  Log.warn (fun m ->
                      m "failed to remove deprecated time-offset key: %a"
                        Config_store.pp_write_error e)
            in
            Log.info (fun m ->
                m "migrating deprecated time-offset to S-Platform");
            let (`Raw now_raw) = Hsm_clock.now_raw () in
            match Ptime.add_span now_raw span with
            | None ->
                Log.warn (fun m ->
                    m "stored time offset out of range, skipping migration");
                Lwt.return_unit
            | Some ts ->
                let time_ms = Some (ptime_to_ms_int64 ts) in
                Config.push_local_config
                  { Json.empty_local_conf with time_ms }
                  t
                >|= ignore))

  let rec store_health_watcher ?first_failure_timestamp ~retry_boot t stream =
    (* minimum amount of time the store has to be continuously unhealthy for the HSM to go into Failed state *)
    let failure_state_threshold_s = 60 in
    let* event = Lwt_stream.get stream in
    (* use monotonic clock *)
    let handle_failure current_failure_timestamp =
      match first_failure_timestamp with
      | None ->
          Log.warn (fun f ->
              f
                "store currently unhealthy, waiting to see if this lasts more \
                 than %d seconds"
                failure_state_threshold_s);
          Lwt.return (Some current_failure_timestamp)
      | Some t0 ->
          let elapsed = Int64.(sub current_failure_timestamp t0) in
          if
            Int64.compare elapsed (Duration.of_sec failure_state_threshold_s)
            > 0
          then (
            Log.err (fun f ->
                f "store unhealthy for more than %d seconds: %a -> Failed"
                  failure_state_threshold_s pp_state (state t));
            t.state <- Failed (Some t.state);
            Lwt.return None)
          else Lwt.return (Some t0)
    in
    let handle_event (event, timestamp) =
      match (t.state, event) with
      | Failed (Some previous_state), `Healthy ->
          t.state <- previous_state;
          Log.warn (fun f ->
              f "store now healthy: Failed -> %a" pp_state (state t));
          Lwt.return None
      | Failed None, `Healthy -> (
          Log.info (fun f -> f "store now healthy: Failed -> continue boot");
          let* res = retry_boot () in
          match res with
          | Error (`Msg msg) ->
              Log.err (fun f -> f "boot failed again: %s" msg);
              Lwt.return None
          | Ok (state, (cert, chain, key), (cert', chain', key')) ->
              t.state <- state;
              let tls = tls_of t API in
              tls.key <- key;
              tls.public <- { cert; chain };
              let tls = tls_of t Cluster in
              tls.key <- key';
              tls.public <- { cert = cert'; chain = chain' };
              Lwt.async (fun () -> migrate_deprecated_time_offset t);
              Lwt.return None)
      | _healthy_state, `Healthy ->
          Option.iter
            (fun _ ->
              Log.info (fun f ->
                  f "store recovered before reaching the failure threshold"))
            first_failure_timestamp;
          Lwt.return None (* staying healthy *)
      | Failed _, (`Disconnected _ | `Timeout) ->
          Lwt.return None (* staying unhealthy *)
      | _non_failed_state, `Disconnected `Refused ->
          (* probably removed from cluster *)
          Log.err (fun f ->
              f
                "connection refused, entering failed mode immediately: %a -> \
                 Failed"
                pp_state (state t));
          t.state <- Failed (Some t.state);
          Lwt.return_none
      | _non_failed_state, (`Disconnected _ | `Timeout) ->
          handle_failure timestamp
    in
    match event with
    | Some e ->
        let* first_failure_timestamp = handle_event e in
        store_health_watcher ?first_failure_timestamp ~retry_boot t stream
    | None ->
        Log.err (fun f -> f "store health event stream ended");
        Lwt.return_unit

  let decode_last_tls lastTlsKey lastTlsCert =
    let ( let* ) = Option.bind in
    let* key, chain =
      match (lastTlsKey, lastTlsCert) with
      | None, _ | _, None -> None
      | Some key, Some chain -> Some (key, chain)
    in
    let* key = X509.Private_key.decode_pem key |> Result.to_option in
    let* chain =
      X509.Certificate.decode_pem_multiple chain |> Result.to_option
    in
    Some (key, chain)

  (* Base64 encoded, see [Json.local_conf] *)
  let decode_failed_unlock = function
    | None -> None
    | Some s -> (
        match Base64.decode s with
        | Ok x -> Some x
        | Error (`Msg msg) ->
            Log.warn (fun m ->
                m "ignoring undecodable failed-unlock data: %s" msg);
            None)

  let boot ?(cache_settings = default_cache_settings)
      ?(default_net = "192.168.1.1/24") ~platform software_update_key kv =
    Metrics.set_mem_reporter ();
    let softwareVersion =
      match version_of_string software_version with
      | Ok v -> v
      | Error (_, msg) ->
          invalid_arg ("Invalid softwareVersion, broken NetHSM " ^ msg)
    in
    let info = { Json.vendor = "Nitrokey GmbH"; product = "NetHSM" }
    and device_key = Base64.decode_exn platform.Json.deviceKey
    and system_info =
      {
        Json.softwareVersion;
        softwareBuild = build_tag;
        firmwareVersion = platform.firmwareVersion;
        hardwareVersion = platform.hardwareVersion;
        deviceId = platform.deviceId;
        akPub = platform.akPub;
        pcr = platform.pcr;
      }
    in
    let config_store =
      Config_store.connect kv ~device_id:platform.deviceId ~device_key
    and has_changes = None
    and mbox = Lwt_mvar.create_empty ()
    and res_mbox = Lwt_mvar.create_empty () in
    let open Lwt.Infix in
    let failed_unlock_salt = decode_failed_unlock platform.failedUnlockSalt
    and failed_unlock_digest =
      decode_failed_unlock platform.failedUnlockDigest
    in
    let failed_unlock_known =
      Option.is_some failed_unlock_salt && Option.is_some failed_unlock_digest
    in
    (* Store content can be unusable, for example after a power loss during
       a join. That must not stop the boot: only a running API can repair it. *)
    let normal_boot () =
      Lwt.catch
        (fun () ->
          boot_with_healthy_store ~system_info ~cache_settings
            ~failed_unlock_known ~device_key ~kv ~config_store)
        (* what store read and decode failures raise; anything else is a bug
           or a runtime failure, and still stops the boot *)
        (function
          | Invalid_argument msg -> Lwt.return_error (`Msg msg)
          | e -> Lwt.reraise e)
    in
    let** state, (cert, chain, key), (cert', chain', key') =
      let failed_boot () =
        let state = Failed None in
        let decode_or_generate name lastTlsKey lastTlsCert =
          match decode_last_tls lastTlsKey lastTlsCert with
          | Some (key, cert :: chain) ->
              (* if not, boot into Failed state to make recovery available *)
              Log.warn (fun f ->
                  f
                    "store unhealthy! booting into Failed state with recovered \
                     %s certificate"
                    name);
              Lwt_result.return (cert, chain, key)
          | _ ->
              (* if not, boot into Failed state to make recovery available *)
              Log.warn (fun f ->
                  f
                    "store unhealthy! booting into Failed state with new %s \
                     certificate"
                    name);
              let priv = X509.Private_key.generate `P256 in
              let cert, key = generate_cert priv and chain = [] in
              Lwt_result.return (cert, chain, key)
        in
        let** api =
          decode_or_generate "api" platform.lastTlsKey platform.lastTlsCert
        in
        let** cluster =
          decode_or_generate "cluster" platform.lastTlsClusterKey
            platform.lastTlsClusterCert
        in
        Lwt_result.return (state, api, cluster)
      in
      let* healthy = check_store_healthy kv in
      (* check is store is healthy (reachable), and obtain normal boot state if so *)
      if healthy then (
        Log.app (fun m -> m "connected to store");
        normal_boot () >>= function
        | Ok _ as ok -> Lwt.return ok
        | Error (`Msg msg) ->
            Log.err (fun m -> m "boot failed, going to Failed state: %s" msg);
            failed_boot ())
      else failed_boot ()
    in
    let tls = { key; public = { cert; chain }; kind = API } in
    let tls_cluster =
      { key = key'; public = { cert = cert'; chain = chain' }; kind = Cluster }
    in
    let t =
      {
        state;
        has_changes;
        tls;
        tls_cluster;
        software_update_key;
        kv;
        info;
        system_info;
        config_store;
        mbox;
        res_mbox;
        device_key;
        cache_settings;
        default_net;
        failed_unlock_salt;
        failed_unlock_digest;
      }
    in
    Lwt.async (fun () ->
        store_health_watcher ~retry_boot:normal_boot t (KV.health_events kv));
    let dump_key_ops () =
      let rec dump () =
        Mirage_sleep.ns (Duration.of_hour 1) >>= fun () ->
        Key.dump_keys t >>= dump
      in
      dump ()
    in
    Lwt.async dump_key_ops;
    let discard_old_rate_limits () =
      let rec discard () =
        Mirage_sleep.ns (Duration.of_min 1) >>= fun () ->
        Rate_limit.discard_old_entries (now ());
        discard ()
      in
      discard ()
    in
    Lwt.async discard_old_rate_limits;
    Lwt.async (fun () -> migrate_deprecated_time_offset t);
    Lwt_result.return (t, t.mbox, t.res_mbox)

  let boot ?cache_settings ?default_net ~platform software_update_key kv =
    let* res =
      boot ?cache_settings ?default_net ~platform software_update_key kv
    in
    match res with
    | Ok t -> Lwt.return t
    | Error (`Msg msg) ->
        Log.err (fun m -> m "error booting %s" msg);
        invalid_arg "broken NetHSM"

  let reset_rate_limit () = Rate_limit.reset_all ()
end
