(* Copyright 2023 - 2023, Nitrokey GmbH
   SPDX-License-Identifier: EUPL-1.2
*)

open Rresult.R.Infix

let guard p err = if p then Ok () else Error err

type err = { message : string } [@@deriving to_yojson, jsonschema]

let error message = Yojson.Safe.to_string (err_to_yojson { message })

let nonempty ~name s =
  guard (String.length s > 0) (Printf.sprintf "JSON field %s is empty." name)

let valid_passphrase ~name s =
  guard
    (10 <= String.length s && String.length s <= 200)
    (Printf.sprintf "passphrase %s is not >= 10 and <= 200 characters" name)

let to_ocaml parse json =
  Rresult.R.reword_error (fun m ->
      Printf.sprintf "Invalid data for JSON schema: %s." m)
  @@ parse json

let decode parse data =
  (try Ok (Yojson.Safe.from_string data)
   with Yojson.Json_error msg ->
     Error (Printf.sprintf "Invalid JSON: %s." msg))
  >>= fun json -> to_ocaml parse json

type subject_req = {
  commonName : string;
  countryName : (string[@default ""]);
  localityName : (string[@default ""]);
  stateOrProvinceName : (string[@default ""]);
  organizationName : (string[@default ""]);
  organizationalUnitName : (string[@default ""]);
  emailAddress : (string[@default ""]);
  subjectAltNames : (string list option[@default None]);
}
[@@deriving of_yojson, jsonschema]

let decode_subject json =
  decode subject_req_of_yojson json >>= fun subject ->
  nonempty ~name:"commonName" subject.commonName >>| fun () -> subject

let to_distinguished_name subject =
  let open X509.Distinguished_name in
  let rdn s attr =
    if s = "" then None
    else Some (Relative_distinguished_name.singleton (attr s))
  in
  List.filter_map Fun.id
    [
      rdn subject.commonName (fun s -> CN (Common_name.v s));
      rdn subject.countryName (fun s -> C (Country_name.v s));
      rdn subject.localityName (fun s -> L (Locality_name.v s));
      rdn subject.stateOrProvinceName (fun s -> ST (State_or_province_name.v s));
      rdn subject.organizationName (fun s -> O (Organization_name.v s));
      rdn subject.organizationalUnitName (fun s ->
          OU (Organizational_unit_name.v s));
      rdn subject.emailAddress (fun s -> Mail (Email_address.v s));
    ]

let decode_time s =
  (* since ~sub:true is _not_ passed to of_rfc3339,
     no trailing bytes (third return value will be String.length b.time) *)
  Rresult.R.reword_error
    (function
      | `RFC3339 ((start, stop), e) ->
          Fmt.str "Failed to decode timestamp: %a at position %d to %d."
            Ptime.pp_rfc3339_error e start stop)
    (Ptime.of_rfc3339 s)
  >>= fun (time, off, _) ->
  (* according to spec, we accept only UTC timestamps! *)
  (match off with
    | None | Some 0 -> Ok ()
    | _ -> Error "Error while parsing timestamp. Offset must be 0.")
  >>| fun () -> time

type passphrase_req = { passphrase : string } [@@deriving yojson, jsonschema]

let decode_passphrase json =
  to_ocaml passphrase_req_of_yojson json >>= fun passphrase ->
  valid_passphrase ~name:"passphrase" passphrase.passphrase >>| fun () ->
  passphrase.passphrase

type passphrase_change_req = {
  newPassphrase : string;
  currentPassphrase : string;
}
[@@deriving of_yojson, jsonschema]

let decode_passphrase_change json =
  to_ocaml passphrase_change_req_of_yojson json >>= fun passphrase ->
  valid_passphrase ~name:"passphrase" passphrase.newPassphrase >>| fun () ->
  (passphrase.newPassphrase, passphrase.currentPassphrase)

type provision_req = {
  unlockPassphrase : string;
  adminPassphrase : string;
  systemTime : string;
}
[@@deriving of_yojson, jsonschema]

let decode_provision_req json =
  to_ocaml provision_req_of_yojson json >>= fun b ->
  valid_passphrase ~name:"unlockPassphrase" b.unlockPassphrase >>= fun () ->
  valid_passphrase ~name:"adminPassphrase" b.adminPassphrase >>= fun () ->
  decode_time b.systemTime >>| fun time ->
  (b.unlockPassphrase, b.adminPassphrase, time)

type restore_req = {
  backupPassphrase : (string option[@default None]);
  systemTime : (string option[@default None]);
}
[@@deriving yojson, jsonschema]

let decode_restore_req json =
  decode restore_req_of_yojson json >>= fun b ->
  (match b.systemTime with
    | None -> Ok None
    | Some t -> decode_time t >>| fun t -> Some t)
  >>| fun time -> (time, b.backupPassphrase)

type ipv4 = Ipaddr.V4.t

let ipv4_to_yojson ip = `String (Ipaddr.V4.to_string ip)

let ipv4_of_yojson = function
  | `String ip_str ->
      Rresult.R.reword_error
        (function `Msg msg -> msg)
        (Ipaddr.V4.of_string ip_str)
  | _ -> Error "expected string for IP"

type string_wire = string [@@deriving jsonschema]

let ipv4_jsonschema = string_wire_jsonschema

type cidr_v4 = Ipaddr.V4.Prefix.t

let cidr_v4_jsonschema = string_wire_jsonschema
let cidr_v4_to_yojson ip = `String (Ipaddr.V4.Prefix.to_string ip)

let cidr_v4_of_yojson = function
  | `String ip_str ->
      Rresult.R.reword_error
        (function `Msg msg -> msg)
        (Ipaddr.V4.Prefix.of_string ip_str)
  | _ -> Error "expected string for CIDR"

type network_v4 = { cidr : cidr_v4; gateway : ipv4 option }
[@@deriving yojson, jsonschema]

type ipv6 = Ipaddr.V6.t

let ipv6_jsonschema = string_wire_jsonschema
let ipv6_to_yojson ip = `String (Ipaddr.V6.to_string ip)

let ipv6_of_yojson = function
  | `String ip_str ->
      Rresult.R.reword_error
        (function `Msg msg -> msg)
        (Ipaddr.V6.of_string ip_str)
  | _ -> Error "expected string for IP"

type cidr_v6 = Ipaddr.V6.Prefix.t

let cidr_v6_jsonschema = string_wire_jsonschema
let cidr_v6_to_yojson ip = `String (Ipaddr.V6.Prefix.to_string ip)

let cidr_v6_of_yojson = function
  | `String ip_str ->
      Rresult.R.reword_error
        (function `Msg msg -> msg)
        (Ipaddr.V6.Prefix.of_string ip_str)
  | _ -> Error "expected string for CIDR"

type network_v6 = { cidr : cidr_v6; gateway : ipv6 option }
[@@deriving yojson, jsonschema]

type ip = Ipaddr.t

let ip_jsonschema = string_wire_jsonschema
let ip_to_yojson ip = `String (Ipaddr.to_string ip)

let ip_of_yojson = function
  | `String ip_str ->
      Rresult.R.reword_error
        (function `Msg msg -> msg)
        (Ipaddr.of_string ip_str)
  | _ -> Error "expected string for IP"

let some_or_any = function
  | Some x -> ip_to_yojson x
  | None -> Ipaddr.V4.any |> ipv4_to_yojson

let none_if_any json =
  match ip_of_yojson json with
  | Ok ip ->
      if Ipaddr.(compare ip (V4 V4.any) = 0) then Ok None else Ok (Some ip)
  | Error e -> Error e

type network_api = {
  ipAddress : ipv4;
  netmask : ipv4;
  gateway : ipv4;
  ipv6 : network_v6 option; [@default None]
}
[@@deriving yojson, jsonschema]
(** used for the REST API, for backwards compatibility *)

type network = { ipv4 : network_v4; ipv6 : network_v6 option [@default None] }
[@@deriving yojson, jsonschema]
(** use internally and in storage *)

let decode_network json =
  (* parse API format and immediately transform into internal format *)
  match decode network_api_of_yojson json with
  | Ok (x : network_api) ->
      let gateway =
        if Ipaddr.V4.(compare any x.gateway) = 0 then None else Some x.gateway
      in
      Ipaddr.V4.Prefix.of_netmask ~netmask:x.netmask ~address:x.ipAddress
      |> Result.map_error (fun (`Msg x) -> x)
      >>= fun cidr ->
      let ipv4 : network_v4 = { gateway; cidr } in
      Ok { ipv4; ipv6 = x.ipv6 }
  | Error e -> Error e

let encode_network (net : network) =
  (* encode as network_api *)
  let gateway =
    match net.ipv4.gateway with Some g -> g | None -> Ipaddr.V4.any
  in
  let ipAddress = Ipaddr.V4.Prefix.address net.ipv4.cidr in
  let netmask = Ipaddr.V4.Prefix.netmask net.ipv4.cidr in
  network_api_to_yojson { ipAddress; netmask; gateway; ipv6 = net.ipv6 }

type joiner_kit = {
  (* to allow the old passphrase to still decode the new *)
  backup_salt : string; (* unencrypted *)
  unlock_salt : string; (* encrypted by backup key *)
  (* encrypted by backup key (outer) and unlock
  passphrase (inner) with above salt *)
  locked_domain_key : string;
}
[@@deriving yojson, jsonschema]

let encode_cluster_member_id (t : Int64.t) = `String (Fmt.str "%Lx" t)

let decode_cluster_member_id t =
  try Scanf.sscanf t "%Lx" (fun x -> Ok x)
  with e ->
    let msg = Printexc.to_string e in
    Logs.warn (fun m ->
        m "decode_cluster_member_id: could not parse %S: %s" t msg);
    Error msg

let decode_cluster_member_id_yojson = function
  | `String s -> decode_cluster_member_id s
  | _ -> Error "decode_cluster_member_id_yojson: expected JSON string"

let encode_cluster_member_id_opt = function
  | None -> `Null
  | Some id -> encode_cluster_member_id id

let decode_cluster_member_id_yojson_opt j =
  j |> decode_cluster_member_id_yojson |> Result.map Option.some

type join_req_member = {
  id : int64 option;
      [@to_yojson encode_cluster_member_id_opt]
      [@of_yojson decode_cluster_member_id_yojson_opt]
      [@default None]
  name : string;
  urls : string list;
  learner : bool option; [@default None]
}
[@@deriving yojson, jsonschema]

type join_req = {
  members : join_req_member list;
  joiner_kit : string; [@key "joinerKit"]
  backup_passphrase : string option; [@default None] [@key "backupPassphrase"]
}
[@@deriving yojson, jsonschema]

let check_join_req (req : join_req) =
  let members = req.members in
  let ( let* ) = Result.bind in
  let* () =
    guard (Option.is_some req.backup_passphrase) "missing backup passphrase"
  in
  let* _joiner_kit =
    try
      Base64.decode_exn req.joiner_kit
      |> Yojson.Safe.from_string |> joiner_kit_of_yojson
    with _ -> Error "joiner_kit is not of the expected format"
  in
  let* () =
    guard
      (List.length members >= 2)
      "the join request must have at least members (ourself and an existing \
       member)"
  in
  let names = List.map (fun m -> m.name) members in
  let uniq_names = List.sort_uniq String.compare names in
  let* () =
    guard
      (List.length names = List.length uniq_names)
      "duplicate names for members"
  in
  let* () =
    guard (List.mem "" names)
      "exactly one member (the new joiner) is expected to have an empty name"
  in
  (* the empty name will be replaced by our device-ID down the line *)
  let all_urls = List.map (fun m -> m.urls) members |> List.concat in
  (* the platform passes them to etcd on a space-separated command line *)
  let has_space =
    String.exists (function ' ' | '\t' | '\r' | '\n' -> true | _ -> false)
  in
  let* () =
    guard
      (not (List.exists has_space (names @ all_urls)))
      "member names and URLs must not contain whitespace"
  in
  let check_url s =
    let uri = Uri.of_string s in
    let* () =
      guard
        (Uri.scheme uri = Some "https")
        "member URL must start with https://"
    in
    let* () =
      guard (Uri.port uri = Some 2380) "member URL must have explicit port 2380"
    in
    Ok (Uri.canonicalize uri)
  in
  let rec fold_err acc = function
    | [] -> Ok acc
    | Ok uri :: tl -> fold_err (uri :: acc) tl
    | Error e :: _ -> Error e
  in
  let* uris = fold_err [] (List.map check_url all_urls) in
  let uniq_uris = List.sort_uniq Uri.compare uris in
  let* () =
    guard (List.length uris = List.length uniq_uris) "duplicate member URLs"
  in
  Ok { req with members }

let decode_join_req json =
  let ( let* ) = Result.bind in
  let* req = join_req_of_yojson json in
  check_join_req req

let is_unattended_boot_to_yojson r =
  `Assoc [ ("status", `String (if r then "on" else "off")) ]

let is_unattended_boot_of_yojson content =
  let parse = function
    | `Assoc [ ("status", `String r) ] ->
        if r = "on" then Ok true
        else if r = "off" then Ok false
        else Error "Invalid status data, expected 'on' or 'off'."
    | _ ->
        Error
          "Invalid status data, expected a dictionary with one entry 'status'."
  in
  decode parse content

type time_req = { time : string } [@@deriving yojson, jsonschema]
type log_level = Logs.level

let log_level_jsonschema = string_wire_jsonschema
let log_level_to_string l = Logs.level_to_string (Some l)

let log_level_of_string str =
  match Logs.level_of_string str with
  | Ok (Some lvl) -> Ok lvl
  | Ok None -> Error "parse error for log level"
  | Error (`Msg msg) -> Error msg

let log_level_to_yojson l = `String (log_level_to_string l)

let log_level_of_yojson = function
  | `String l -> log_level_of_string l
  | _ -> Error "expected string as log level"

type log = {
  ipAddress : ip option; [@to_yojson some_or_any] [@of_yojson none_if_any]
  port : int;
  logLevel : log_level;
}
[@@deriving yojson, jsonschema]

type random_req = { length : int } [@@deriving of_yojson, jsonschema]

let random_req_of_yojson x =
  random_req_of_yojson x >>= fun rr ->
  if rr.length < 1 || rr.length > 1024 then
    Error "length must be between 1 and 1024"
  else Ok rr

type private_key = {
  primeP : (string[@default ""]);
  primeQ : (string[@default ""]);
  publicExponent : (string[@default ""]);
  data : (string[@default ""]);
}
[@@deriving of_yojson, jsonschema]

type mechanism =
  | RSA_Decryption_RAW
  | RSA_Decryption_PKCS1
  | RSA_Decryption_OAEP_MD5
  | RSA_Decryption_OAEP_SHA1
  | RSA_Decryption_OAEP_SHA224
  | RSA_Decryption_OAEP_SHA256
  | RSA_Decryption_OAEP_SHA384
  | RSA_Decryption_OAEP_SHA512
  | RSA_Signature_PKCS1
  | RSA_Signature_PSS_MD5
  | RSA_Signature_PSS_SHA1
  | RSA_Signature_PSS_SHA224
  | RSA_Signature_PSS_SHA256
  | RSA_Signature_PSS_SHA384
  | RSA_Signature_PSS_SHA512
  | EdDSA_Signature
  | ECDSA_Signature
  | BIP340_Signature
  | AES_Encryption_CBC
  | AES_Decryption_CBC
  | AES_Encryption_GCM
  | AES_Decryption_GCM
[@@deriving yojson, jsonschema, ord]

let mechanism_of_yojson = function
  | `String _ as s -> mechanism_of_yojson (`List [ s ])
  | _ -> Error "Expected JSON string for mechanism"

let head = function `List [ l ] -> l | _ -> assert false
(* deriving yojson, jsonschema for polymorphic variants without
   arguments always returns a singleton *)

let mechanism_to_yojson mechanism = head @@ mechanism_to_yojson mechanism

module MS = struct
  include Set.Make (struct
    type t = mechanism

    let compare (a : mechanism) (b : mechanism) = compare a b
  end)

  type wire = string list [@@deriving jsonschema]

  let t_jsonschema = wire_jsonschema
  let to_yojson ms = `List (List.map mechanism_to_yojson (elements ms))

  let of_yojson = function
    | `List ms ->
        List.fold_left
          (fun acc m ->
            acc >>= fun acc ->
            mechanism_of_yojson m >>| fun m -> m :: acc)
          (Ok []) ms
        >>| fun ms -> of_list ms
    | _ -> Error "Expected JSON list for mechanisms"
end

let mechanisms_of_string m =
  List.fold_left
    (fun acc r ->
      acc >>= fun acc ->
      mechanism_of_yojson (`String r) >>| fun m -> m :: acc)
    (Ok [])
    (Astring.String.cuts ~sep:"," m)
  >>| fun ms -> MS.of_list ms

module TagSet = struct
  include Set.Make (String)

  type wire = string list [@@deriving jsonschema]

  let t_jsonschema = wire_jsonschema
  let to_yojson set = `List (List.map (fun s -> `String s) (elements set))

  let of_yojson = function
    | `List ms ->
        List.fold_left
          (fun acc m ->
            acc >>= fun acc ->
            match m with
            | `String m -> Ok (m :: acc)
            | _ -> Error "Expected string fields")
          (Ok []) ms
        >>| fun ms -> of_list ms
    | _ -> Error "Expected JSON list for tags"
end

let tagset_of_string m = Astring.String.cuts ~sep:"," m |> TagSet.of_list

type key_type =
  | RSA
  | Curve25519
  | EC_P224 (* unsupported, only for DB backward compatibility *)
  | EC_P256
  | EC_P384
  | EC_P521
  | EC_P256K1
  | BrainpoolP256
  | BrainpoolP384
  | BrainpoolP512
  | Generic
[@@deriving yojson, jsonschema]

let key_type_of_yojson = function
  | `String _ as s -> key_type_of_yojson (`List [ s ])
  | _ -> Error "Expected JSON string for type"

let key_type_to_yojson typ = head @@ key_type_to_yojson typ

let type_matches_mechanism typ m =
  match typ with
  | RSA ->
      List.mem m
        [
          RSA_Decryption_RAW;
          RSA_Decryption_PKCS1;
          RSA_Decryption_OAEP_MD5;
          RSA_Decryption_OAEP_SHA1;
          RSA_Decryption_OAEP_SHA224;
          RSA_Decryption_OAEP_SHA256;
          RSA_Decryption_OAEP_SHA384;
          RSA_Decryption_OAEP_SHA512;
          RSA_Signature_PKCS1;
          RSA_Signature_PSS_MD5;
          RSA_Signature_PSS_SHA1;
          RSA_Signature_PSS_SHA224;
          RSA_Signature_PSS_SHA256;
          RSA_Signature_PSS_SHA384;
          RSA_Signature_PSS_SHA512;
        ]
  | Curve25519 -> m = EdDSA_Signature
  | EC_P224 -> false
  | EC_P256 -> m = ECDSA_Signature
  | EC_P384 -> m = ECDSA_Signature
  | EC_P521 -> m = ECDSA_Signature
  | EC_P256K1 -> List.mem m [ ECDSA_Signature; BIP340_Signature ]
  | BrainpoolP256 -> m = ECDSA_Signature
  | BrainpoolP384 -> m = ECDSA_Signature
  | BrainpoolP512 -> m = ECDSA_Signature
  | Generic ->
      List.mem m
        [
          AES_Encryption_CBC;
          AES_Decryption_CBC;
          AES_Encryption_GCM;
          AES_Decryption_GCM;
        ]

type rsa_public_key = { modulus : string; publicExponent : string }
[@@deriving to_yojson]

type ec_public_key = { data : string } [@@deriving to_yojson]

type restrictions = { tags : (TagSet.t[@default TagSet.empty]) }
[@@deriving yojson, jsonschema]

module Label : sig
  type t = private string [@@deriving yojson]
  (** a valid UTF-8 string *)

  val t_jsonschema : [> `Assoc of (string * [> `String of string ]) list ]
  val of_string : string -> (t, string) result
  val empty : t
  val max_length_bytes : int
  val equal : t -> t -> bool
end = struct
  type t = string [@@deriving yojson, jsonschema]

  let empty = ""
  let max_length_bytes = 32

  let of_string str =
    if String.length str > max_length_bytes then
      Fmt.error "Label is too long, max %d bytes" max_length_bytes
    else if String.is_valid_utf_8 str then Ok str
    else Error "Label is not valid UTF-8"

  let of_yojson json = Result.bind (of_yojson json) of_string
  let equal = String.equal
end

type label_req = { label : Label.t } [@@deriving yojson, jsonschema]

(* this is only serialized, never parsed from users *)
type public_key = {
  mechanisms : MS.t;
  typ : key_type; [@key "type"]
  operations : int;
  public : (Yojson.Safe.t[@default `Null]);
  restrictions : restrictions;
  label : Label.t; [@default Label.empty]
}
[@@deriving to_yojson]

type private_key_req = {
  mechanisms : MS.t;
  restrictions : (restrictions[@default { tags = TagSet.empty }]);
  typ : key_type; [@key "type"]
  priv : private_key; [@key "private"]
  label : Label.t; [@default Label.empty]
}
[@@deriving of_yojson, jsonschema]

type private_key_multipart_req = {
  mechanisms : MS.t;
  restrictions : (restrictions[@default { tags = TagSet.empty }]);
  label : Label.t; [@default Label.empty]
}
[@@deriving of_yojson, jsonschema]

type decrypt_mode =
  | RAW
  | PKCS1
  | OAEP_MD5
  | OAEP_SHA1
  | OAEP_SHA224
  | OAEP_SHA256
  | OAEP_SHA384
  | OAEP_SHA512
  | AES_CBC
  | AES_GCM
[@@deriving yojson, jsonschema]

let mechanism_of_decrypt_mode = function
  | RAW -> RSA_Decryption_RAW
  | PKCS1 -> RSA_Decryption_PKCS1
  | OAEP_MD5 -> RSA_Decryption_OAEP_MD5
  | OAEP_SHA1 -> RSA_Decryption_OAEP_SHA1
  | OAEP_SHA224 -> RSA_Decryption_OAEP_SHA224
  | OAEP_SHA256 -> RSA_Decryption_OAEP_SHA256
  | OAEP_SHA384 -> RSA_Decryption_OAEP_SHA384
  | OAEP_SHA512 -> RSA_Decryption_OAEP_SHA512
  | AES_CBC -> AES_Decryption_CBC
  | AES_GCM -> AES_Decryption_GCM

let decrypt_mode_of_yojson = function
  | `String _ as s -> decrypt_mode_of_yojson (`List [ s ])
  | _ -> Error "Expected JSON string for decrypt mode"

type decrypt_req = {
  mode : decrypt_mode;
  encrypted : string;
  iv : (string option[@default None]);
}
[@@deriving yojson, jsonschema]

type encrypt_mode = AES_CBC | AES_GCM [@@deriving yojson, jsonschema]

let mechanism_of_encrypt_mode = function
  | AES_CBC -> AES_Encryption_CBC
  | AES_GCM -> AES_Encryption_GCM

let encrypt_mode_of_yojson = function
  | `String _ as s -> encrypt_mode_of_yojson (`List [ s ])
  | _ -> Error "Expected JSON string for encrypt mode"

type encrypt_req = {
  mode : encrypt_mode;
  message : string;
  iv : (string option[@default None]);
}
[@@deriving yojson, jsonschema]

type sign_mode =
  | PKCS1
  | PSS_MD5
  | PSS_SHA1
  | PSS_SHA224
  | PSS_SHA256
  | PSS_SHA384
  | PSS_SHA512
  | EdDSA
  | ECDSA
  | BIP340
[@@deriving yojson, jsonschema]

let mechanism_of_sign_mode = function
  | PKCS1 -> RSA_Signature_PKCS1
  | PSS_MD5 -> RSA_Signature_PSS_MD5
  | PSS_SHA1 -> RSA_Signature_PSS_SHA1
  | PSS_SHA224 -> RSA_Signature_PSS_SHA224
  | PSS_SHA256 -> RSA_Signature_PSS_SHA256
  | PSS_SHA384 -> RSA_Signature_PSS_SHA384
  | PSS_SHA512 -> RSA_Signature_PSS_SHA512
  | EdDSA -> EdDSA_Signature
  | ECDSA -> ECDSA_Signature
  | BIP340 -> BIP340_Signature

let sign_mode_of_yojson = function
  | `String _ as s -> sign_mode_of_yojson (`List [ s ])
  | _ -> Error "Expected JSON string for sign mode"

type sign_req = { mode : sign_mode; message : string }
[@@deriving yojson, jsonschema]

type generate_key_req = {
  mechanisms : MS.t;
  typ : key_type; [@key "type"]
  length : (int[@default 0]);
  id : (string[@default ""]);
  restrictions : (restrictions[@default { tags = TagSet.empty }]);
  label : Label.t; [@default Label.empty]
}
[@@deriving yojson, jsonschema]

type tls_generate_key_req = {
  typ : key_type; [@key "type"]
  length : (int[@default 0]);
}
[@@deriving yojson, jsonschema]

let has_valid_chars s =
  Astring.String.for_all
    (function
      | 'a' .. 'z' | 'A' .. 'Z' | '0' .. '9' | '_' | '-' | '.' -> true
      | _ -> false)
    s

let valid_id id =
  guard (String.length id >= 1) "ID cannot be shorter than 1 character."
  >>= fun () ->
  guard (String.length id <= 128) "ID cannot be longer than 128 characters."
  >>= fun () ->
  guard (has_valid_chars id)
    "ID may only contain alphanumeric characters, underscores, dashes, and \
     dots."
  >>= fun () ->
  guard
    (not
       (String.get id 0 = '_' || String.get id 0 = '-' || String.get id 0 = '.'))
    "ID cannot start with underscore, dash, or dot."
  >>| fun () -> id

let decode_generate_key_req s =
  decode generate_key_req_of_yojson s >>= fun r ->
  (match r.typ with
    | RSA ->
        guard
          (1024 <= r.length && r.length <= 8192)
          "RSA key length must be between 1024 and 8192."
    | _ -> Ok ())
  >>= fun () ->
  guard
    (MS.for_all (type_matches_mechanism r.typ) r.mechanisms)
    "Mechanism does not match key type"
  >>= fun () ->
  guard (MS.cardinal r.mechanisms > 0) "Empty set of mechanisms" >>= fun () ->
  let empty_or_valid id = if String.length id = 0 then Ok "" else valid_id id in
  empty_or_valid r.id >>| fun _ -> r

type move_key_req = { newId : string } [@@deriving yojson, jsonschema]

let decode_move_key_req data =
  decode move_key_req_of_yojson data >>= fun move_req ->
  nonempty ~name:"newId" move_req.newId >>= fun () -> valid_id move_req.newId

type role = [ `Administrator | `Operator | `Metrics | `Backup ]
[@@deriving yojson, jsonschema]

let role_to_yojson role = head @@ role_to_yojson role

let role_of_yojson = function
  | `String _ as l -> role_of_yojson (`List [ l ])
  | _ -> Error "expected string as role"

type user_req = { realName : string; role : role; passphrase : string }
[@@deriving yojson, jsonschema]

type namespace = { namespace : string } [@@deriving yojson, jsonschema]

let namespace_to_yojson namespace =
  let namespace = Option.value ~default:"" namespace in
  namespace_to_yojson { namespace }

let valid_namespace = function None -> Ok () | Some x -> valid_id x >>| ignore

let decode_user_req content =
  decode user_req_of_yojson content >>= fun user ->
  valid_passphrase ~name:"passphrase" user.passphrase >>| fun () -> user

type user_res = { realName : string; role : role }
[@@deriving yojson, jsonschema]

type info = { vendor : string; product : string }
[@@deriving yojson, jsonschema]

type state = [ `Unprovisioned | `Operational | `Locked | `Failed ]
[@@deriving yojson, jsonschema]

type member_req = { urls : string list } [@@deriving yojson, jsonschema]

let state_to_yojson state = `Assoc [ ("state", head @@ state_to_yojson state) ]

type cluster_log_item = Yojson.Safe.t [@@deriving yojson]

let cluster_log_item_jsonschema =
  `Assoc [ ("type", `String "object"); ("additionalProperties", `Bool true) ]

type cluster_snapshot = {
  hash : int;
  revision : int;
  totalKey : int;
  totalSize : int;
  version : string option; [@default None]
}
[@@deriving yojson, jsonschema]

type cluster_state = {
  exited : int option; [@default None]
  signaled : int option; [@default None]
  stopped : int option; [@default None]
  running : bool;
}
[@@deriving yojson, jsonschema]

(* must be in sync with diagnose_data in src/u-root/uinit/s_platform.go *)
type diagnose_data = {
  clusterLogs : cluster_log_item list;
  clusterSnapshot : cluster_snapshot option; [@default None]
  clusterState : cluster_state;
}
[@@deriving yojson, jsonschema]

let mock_diagnose_data =
  {
    clusterLogs =
      [
        `Assoc [ ("level", `String "error"); ("msg", `String "Mock: no etcd") ];
      ];
    clusterSnapshot = None;
    clusterState =
      { exited = None; signaled = None; stopped = None; running = false };
  }

type version = int * int

let version_jsonschema = string_wire_jsonschema
let version_to_string (major, minor) = Printf.sprintf "%u.%u" major minor
let version_to_yojson v = `String (version_to_string v)
let version_of_yojson _ = Error "Cannot convert version"

type assoc_list = (string * string) list

let assoc_list_jsonschema =
  `Assoc [ ("type", `String "object"); ("additionalProperties", `Bool true) ]

let assoc_list_to_yojson l =
  let f (k, v) = (k, `String v) in
  `Assoc (List.map f l)

let assoc_list_of_yojson = function
  | `Assoc l ->
      let rec map l acc =
        match l with
        | [] -> Ok (List.rev acc)
        | (k, `String v) :: tl -> map tl ((k, v) :: acc)
        | _ -> Error "Expected only string values in JSON object"
      in
      map l []
  | _ -> Error "Expected JSON object"

let string_to_yojson cs =
  let b64 = Base64.encode_exn cs in
  `String b64

let string_of_yojson = function
  | `String s -> (
      match Base64.decode s with Ok s -> Ok s | Error (`Msg msg) -> Error msg)
  | _ -> Error "Expected JSON string"

type system_info = {
  softwareVersion : version;
  softwareBuild : string;
  firmwareVersion : string;
  hardwareVersion : string;
  deviceId : string;
  akPub : assoc_list;
  pcr : assoc_list;
}
[@@deriving yojson, jsonschema]

let network_config_of_string = function
  | `Null -> Ok None
  | `String "" -> Ok None
  | `String s ->
      Yojson.Safe.from_string s |> network_of_yojson |> Result.map Option.some
  | _ -> Error "expecting serialized network config"

type network_config = string option [@@deriving jsonschema]

(* must be in sync with platformData in src/u-root/uinit/tpm.go *)
type platform_data = {
  deviceId : string;
  deviceKey : string;
  pcr : assoc_list;
  akPub : assoc_list;
  hardwareVersion : string;
  firmwareVersion : string;
  networkConfig : network option;
      [@default None]
      [@of_yojson network_config_of_string]
      [@ref "network_config"]
  lastTlsCert : string option; [@default None]
  lastTlsKey : string option; [@default None]
  lastTlsClusterCert : string option; [@default None]
  lastTlsClusterKey : string option; [@default None]
  failedUnlockSalt : string option; [@default None]
  failedUnlockDigest : string option; [@default None]
}
[@@deriving yojson, jsonschema]

let network_config_to_string = function
  | None -> `Null
  | Some net ->
      let payload = network_to_yojson net |> Yojson.Safe.to_string in
      `String payload

(* Wire format for SET-LOCAL-CONFIG. All fields are optional so that absent
   fields keep their existing value on the S-Platform side. time_offset_s is
   absent because S-Platform owns it. time_ms is only set when forwarding a
   PUT /config/time request. Must be in sync with localConfUpdate in
   src/u-root/internal/localconf/localconf.go *)
type local_conf = {
  tls_cert : string option; [@default None]
  tls_key : string option; [@default None]
  tls_cluster_cert : string option; [@default None]
  tls_cluster_key : string option; [@default None]
  tls_cluster_ca : string option; [@default None]
  device_id : string option; [@default None]
  network_config : network option;
      [@default None]
      [@to_yojson network_config_to_string]
      [@ref "network_config"]
  (* raw bytes, Base64 encoded, because JSON strings must be valid UTF-8 *)
  failed_unlock_salt : string option; [@default None]
  failed_unlock_digest : string option; [@default None]
  ntp_ip : string option; [@default None]
  nts_name : string option; [@default None]
  time_ms : int64 option; [@default None]
}
[@@deriving yojson, jsonschema]

type ntp_config = {
  ntpIP : string option; [@default None]
  ntsName : string option; [@default None]
}
[@@deriving yojson, jsonschema]

(* Convert an optional config value for a SET-LOCAL-CONFIG update: Some v → Some v
   (set the field), None → Some "" (tell S-Platform to unset the field).
   Never returns None — that would omit the field and leave the old value intact. *)
let set_or_clear = Option.fold ~none:(Some "") ~some:Option.some

(* All-None local_conf for use as a base with record update syntax *)
let empty_local_conf =
  {
    tls_cert = None;
    tls_key = None;
    tls_cluster_cert = None;
    tls_cluster_key = None;
    tls_cluster_ca = None;
    device_id = None;
    network_config = None;
    failed_unlock_salt = None;
    failed_unlock_digest = None;
    ntp_ip = None;
    nts_name = None;
    time_ms = None;
  }

let parse_platform_data s = decode platform_data_of_yojson s
let parse_diagnose_data s = decode diagnose_data_of_yojson s
