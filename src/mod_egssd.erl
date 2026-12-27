%%%-------------------------------------------------------------------
%%% Kerberos by way of egssd: its settings, and the three places in which
%%% ejabberd itself speaks GSSAPI, SASL with clients and logging in to LDAP
%%% and PostgreSQL. For passwords see ejabberd_auth_egssd.
%%%
%%% None of xmpp, eldap and p1_pgsql know about egssd. They get a fun that turns
%%% what the peer sent into what to answer and another fun, until it's over.
%%%
%%% It also keeps some resources for services that act for our users, such as
%%% game servers. See managed_resources.
%%%-------------------------------------------------------------------

-module(mod_egssd).

-behaviour(gen_mod).

%% gen_mod
-export([start/2, stop/1, reload/3, depends/2, mod_opt_type/1, mod_options/1, mod_doc/0]).
%% For everyone who wants to use the functions in egssd
-export([opts/1]).
%% econf
-export([format_error/1]).
%% ejabberd_c2s, ejabberd_sql, and everyone who uses eldap_pool
-export([sasl_fun/1, pgsql_opts/1, ldap_opts/2]).
%% hooks
-export([c2s_auth_result/3, c2s_handle_bind/1, c2s_unbinded_packet/2, c2s_handle_sasl2_inline/1]).

-include_lib("xmpp/include/xmpp.hrl").
-include("logger.hrl").
-include("translate.hrl").
-include("eldap.hrl").

%%%===================================================================
%%% gen_mod
%%%===================================================================
start(Host, _Opts) ->
    case application:ensure_all_started(egssd) of
	{ok, _} ->
	    warn(Host),
	    %% Before everyone else who has something to do there
	    {ok, [{hook, c2s_auth_result, c2s_auth_result, 5},
		  {hook, c2s_handle_bind, c2s_handle_bind, 5},
		  {hook, c2s_unbinded_packet, c2s_unbinded_packet, 5},
		  {hook, c2s_handle_sasl2_inline, c2s_handle_sasl2_inline, 5}]};
	{error, _} = Error ->
	    Error
    end.

%% Other hosts may be using it, and it does nothing by itself
stop(_Host) -> ok.

%% Nobody holds on to the options
reload(Host, _NewOpts, _OldOpts) -> warn(Host).

depends(_Host, _Opts) -> [].

mod_opt_type(server_principal) -> principal();
%% Ignored, but it was there once
mod_opt_type(client_principal) -> principal();
mod_opt_type(realm) -> econf:non_empty(econf:binary());
mod_opt_type(ldap_principal) -> principal();
mod_opt_type(sql_gssapi) -> econf:bool();
mod_opt_type(group_filter) -> econf:ldap_filter();
mod_opt_type(group_attr) -> econf:non_empty(econf:binary());
mod_opt_type(member_attr) -> econf:non_empty(econf:binary());
mod_opt_type(member_type) -> econf:enum([dn, name]);
mod_opt_type(managed_resources) ->
    econf:and_then(
      econf:map(
	econf:and_then(econf:non_empty(econf:resource()), fun string:casefold/1),
	principal(),
	[unique, {return, map}]),
      fun(Managed) ->
	      Prefixes = maps:keys(Managed),
	      case [{A, B} || A <- Prefixes, B <- Prefixes, A /= B, starts_with(B, A)] of
		  [] -> Managed;
		  [{A, B} | _] ->
		      econf:fail({external_module_error, ?MODULE, {prefix_overlap, A, B}})
	      end
      end).

format_error({prefix_overlap, A, B}) ->
    lists:flatten(
      io_lib:format("Resources that start with '~ts' also start with '~ts', "
		    "and can only have one principal", [B, A])).

principal() -> econf:binary("^[^@]+@[^@]+$").

%% Those without a default are required
mod_options(_Host) ->
    [server_principal,
     {client_principal, undefined},
     {realm, undefined},
     {ldap_principal, undefined},
     {sql_gssapi, false},
     {group_filter, undefined},
     {group_attr, undefined},
     {member_attr, undefined},
     {member_type, undefined},
     {managed_resources, #{}}].

mod_doc() ->
    #{desc =>
	  [?T("Kerberos authentication, by way of egssd: the SASL mechanism "
	      "GSSAPI for clients that use TLS, with any 'auth_method', "
	      "passwords with 'auth_method: egssd', "
	      "and GSSAPI for connections to LDAP and PostgreSQL."), "",
	   ?T("There is only one directory, that of the toplevel options "
	      "'ldap_servers', 'ldap_base', 'ldap_uids', 'ldap_filter' and so on. "
	      "Everything in ejabberd that uses LDAP, "
	      "such as 'mod_vcard' and 'mod_shared_roster_ldap', connects as "
	      "whoever gssproxy says we are, "
	      "unless there is an 'ldap_rootdn'. These connections "
	      "always verify certificates, whatever 'ldap_tls_verify' says, with "
	      "'ldap_tls_cacertfile' or else 'ca_file'."), "",
	   ?T("A toplevel 'ldap_filter' that only matches users, such as "
	      "'(objectClass=inetOrgPerson)', hides the groups from "
	      "'mod_shared_roster_ldap', which inherits it. Give that module an "
	      "'ldap_filter' of its own, such as '(objectClass=*)'.")],
      opts =>
	  [{server_principal,
	    #{value => ?T("Principal"),
	      desc => ?T("Who we are to our users, with the realm.")}},
	   {realm,
	    #{value => ?T("Realm"),
	      desc => ?T("Where our users are. The default is the realm of 'server_principal'.")}},
	   {ldap_principal,
	    #{value => ?T("Principal"),
	      desc => ?T("Who the LDAP server is, if not ldap/hostname.")}},
	   {sql_gssapi,
	    #{value => "true | false",
	      desc => ?T("Whether to log in to PostgreSQL with GSSAPI, with "
			 "the role in 'sql_username'. The server has to be "
			 "postgres/hostname, for the hostname in 'sql_server'. "
			 "'sql_password' is not used, and a server that doesn't ask for "
			 "GSSAPI is refused. This proves who the server is, but does not "
			 "protect the connection: use 'sql_ssl' and 'sql_ssl_verify'. "
			 "The default is 'false'.")}},
	   {group_filter,
	    #{value => ?T("Filter"),
	      desc => ?T("What a group is to the directory, as 'ldap_filter' is for users. "
			 "The default is '(objectClass=posixGroup)'. This and the options "
			 "below are for modules that ask egssd about groups.")}},
	   {group_attr,
	    #{value => ?T("Attribute"),
	      desc => ?T("Where a group has its name. The default is 'cn'.")}},
	   {member_attr,
	    #{value => ?T("Attribute"),
	      desc => ?T("Where a group has its members. The default is 'memberUid'.")}},
	   {member_type,
	    #{value => "dn | name",
	      desc => ?T("What a group has for members. The default is 'name'.")}},
	   {managed_resources,
	    #{value => "{Prefix: Principal}",
	      desc => ?T("Resources that belong to services, such as game servers, "
			 "that log in for our users: with GSSAPI as themselves, and "
			 "with the JID of the user as the authorization identity. "
			 "'palworld' stands for every resource that starts with it, "
			 "in upper or lower case, so for 'palworld.world0' and "
			 "'palworldish' too. No entry can start with another one. "
			 "Nobody but the "
			 "principal can use these resources. The principal can act for "
			 "every user that exists, but not with any other resource. "
			 "The default is not to have any.")}}],
      example =>
	  ["auth_method: [egssd]",
	   "ldap_servers: [ldap.example.com]",
	   "ldap_encrypt: tls",
	   "ldap_base: \"dc=example,dc=com\"",
	   "modules:",
	   "  mod_egssd:",
	   "    server_principal: xmpp/chat.example.com@EXAMPLE.COM",
	   "    managed_resources:",
	   "      palworld: palworld/games.example.com@EXAMPLE.COM"]}.

%%%===================================================================
%%% Settings
%%%===================================================================

%% Options for the functions in egssd. Fails if this module isn't configured
%% for Host.
-spec opts(binary()) -> egssd:opts().
opts(Host) ->
    #{} = ModOpts = mod_opts(Host),
    Opt = fun(Key) -> gen_mod:get_opt(Key, ModOpts) end,
    defined(#{server_principal => Opt(server_principal),
	      realm => Opt(realm),
	      ldap => ldap(Host, Opt)}).

%% Not gen_mod:get_module_opt/3, since connections to the database are made
%% before there are any modules
mod_opts(Host) ->
    case lists:keyfind(?MODULE, 1, ejabberd_option:modules(Host)) of
	{_, Opts, _} -> Opts;
	false -> undefined
    end.

ldap(Host, Opt) ->
    case ldap_users(Host) of
	{{ok, Uid}, Filter} -> ldap(Host, Uid, Filter, Opt);
	{error, _} -> undefined
    end.

ldap(Host, Uid, Filter, Opt) ->
    defined(#{hosts => ejabberd_option:ldap_servers(Host) ++ ejabberd_option:ldap_backups(Host),
	      port => ejabberd_option:ldap_port(Host),
	      tls => tls(Host),
	      tls_opts => tls_opts(Host),
	      base => ejabberd_option:ldap_base(Host),
	      service => Opt(ldap_principal),
	      user_attr => Uid,
	      user_filter => Filter,
	      group_filter => Opt(group_filter),
	      group_attr => Opt(group_attr),
	      member_attr => Opt(member_attr),
	      member_type => Opt(member_type)}).

tls(Host) ->
    case ejabberd_option:ldap_encrypt(Host) of
	tls -> ldaps;
	starttls -> starttls;
	none -> none
    end.

%% ldap_tls_verify is false unless someone changes it, and there is no way to
%% tell if they did. It is of no consequence here: we always verify.
tls_opts(Host) ->
    [{Key, Value}
     || {Key, Value} <- [{cacertfile, cacertfile(ejabberd_option:ldap_tls_cacertfile(Host))},
			 {certfile, ejabberd_option:ldap_tls_certfile(Host)},
			 {depth, ejabberd_option:ldap_tls_depth(Host)}],
	Value /= undefined].

cacertfile(undefined) -> ejabberd_option:ca_file();
cacertfile(File) -> File.

%% The filter that finds the users that ejabberd finds too, or none if there is
%% no way to tell egssd
ldap_users(Host) ->
    Uid = case ejabberd_option:ldap_uids(Host) of
	      [{Attr, <<"%u">>}] -> {ok, Attr};
	      [{Attr}] -> {ok, Attr};
	      _ -> {error, ldap_uids}
	  end,
    Filter = ejabberd_option:ldap_filter(Host),
    case {Uid, binary:match(Filter, <<"%u">>)} of
	{{ok, _}, nomatch} when Filter == <<>> -> {Uid, undefined};
	{{ok, _}, nomatch} -> {Uid, Filter};
	{{ok, _}, _} -> {error, ldap_filter};
	{Error, _} -> Error
    end.

defined(Map) ->
    maps:filter(fun(_, Value) -> Value /= undefined end, Map).

warn(Host) ->
    case mod_opts(Host) of
	#{client_principal := undefined} ->
	    ok;
	#{} ->
	    ?WARNING_MSG("mod_egssd: client_principal for ~ts is ignored, "
			 "gssproxy decides who we are", [Host])
    end,
    case {ejabberd_option:ldap_encrypt(Host), ejabberd_option:ldap_base(Host)} of
	{_, <<>>} ->
	    ok;
	{none, _} ->
	    ?WARNING_MSG("mod_egssd: ldap_encrypt is none for ~ts, anyone on "
			 "the network can forge what LDAP says", [Host]);
	{starttls, _} ->
	    ?WARNING_MSG("mod_egssd: ldap_encrypt is starttls for ~ts, which "
			 "egssd supports but ejabberd's own LDAP client doesn't: "
			 "that one doesn't encrypt anything. Use tls instead", [Host]);
	{tls, _} ->
	    ok
    end,
    case ldap_users(Host) of
	{error, Option} ->
	    ?WARNING_MSG("mod_egssd: ~ts for ~ts is too complicated for egssd, "
			 "which won't look for groups", [Option, Host]);
	_ ->
	    ok
    end.

%%%===================================================================
%%% SASL
%%%===================================================================

%% The realm says which host a principal is a user of: alice@EXAMPLE.COM is
%% alice on all of the hosts that have this module with that realm. Everyone
%% with a principal and without an instance is such a user. Use the 'access'
%% option of the listener if that's too many people.
-spec sasl_fun(binary()) -> xmpp_sasl_gssapi:step_fun().
sasl_fun(Host) ->
    fun(ClientIn) ->
	    try
		Opts = opts(Host),
		Authorize = fun(Peer, AuthzId) -> authorize(Peer, AuthzId, Host, Opts) end,
		egssd:new_sasl_server(Authorize, Opts)
	    of
		{ok, Context} -> sasl_step(Context, ClientIn);
		{error, Reason} -> {error, explain(Reason)}
	    catch
		%% was removed from the configuration just now
		_:_ -> {error, explain(not_configured)}
	    end
    end.

sasl_step(Context, ClientIn) ->
    case egssd:step(Context, ClientIn) of
	{continue, ServerOut} ->
	    {continue, ServerOut, fun(Next) -> sasl_step(Context, Next) end};
	{ok, #{peer := Peer, identity := {Role, User}}, <<>>} ->
	    {ok, User, ejabberd_auth_egssd, {?MODULE, Role, Peer}};
	{error, Reason} ->
	    {error, explain(Reason)}
    end.

%% These end up both in the log and with the client, who gets to know no more
%% than it has to
explain({unauthorized, {banned, Reason}}) ->
    {'account-disabled', Reason};
explain({unauthorized, authzid}) ->
    {'invalid-authzid', <<"Not allowed to act as someone else">>};
explain({unauthorized, no_such_user}) ->
    {'invalid-authzid', <<"No such user">>};
explain({unauthorized, _}) ->
    {'not-authorized', <<"Not a user of this server">>};
explain({sasl, _}) ->
    {'malformed-request', <<"Malformed GSSAPI negotiation">>};
explain(Reason) when Reason == timeout; Reason == busy;
		     Reason == too_many_contexts; Reason == closed ->
    {'temporary-auth-failure', <<"Try again later">>};
explain(Reason) ->
    ?WARNING_MSG("GSSAPI authentication failed: ~p", [Reason]),
    {'not-authorized', <<"GSSAPI authentication failed">>}.

%% Users may be themselves, and services may be any user
authorize(Peer, AuthzId, Host, Opts) ->
    SameUser = egssd:same_user(realm(Opts)),
    Wanted = localpart(AuthzId, Host),
    case SameUser(Peer, Wanted) of
	{ok, User} ->
	    %% Kerberos has Alice and alice, XMPP doesn't
	    case jid:nodeprep(User) of
		User -> check_ban(self, User, Host);
		_ -> {error, not_a_localpart}
	    end;
	{error, _} = Error ->
	    case lists:member(Peer, maps:values(managed_resources(Host))) of
		true -> authorize_service(jid:nodeprep(Wanted), Host);
		false -> Error
	    end
    end.

authorize_service(User, _Host) when User == error; User == <<>> ->
    {error, authzid};
authorize_service(User, Host) ->
    %% Whoever has a ticket exists, but this is just a name
    case ejabberd_auth:user_exists(User, Host) of
	true -> check_ban(service, User, Host);
	false -> {error, no_such_user}
    end.

realm(#{realm := Realm}) -> Realm;
realm(#{server_principal := Principal}) ->
    lists:last(binary:split(Principal, <<"@">>, [global])).

%% RFC 6120, 6.3.8 wants a bare JID, but not everyone read that
localpart(AuthzId, Host) ->
    case binary:split(AuthzId, <<"@">>) of
	[User, Domain] ->
	    case jid:nameprep(Domain) of
		Host -> User;
		_ -> AuthzId
	    end;
	_ ->
	    AuthzId
    end.

%% ejabberd_auth does this when checking a password, but there isn't one here
check_ban(Role, User, Host) ->
    case mod_admin_extra:get_ban_details(User, Host) of
	[] ->
	    {ok, {Role, User}};
	Details ->
	    Reason = proplists:get_value("reason", Details, <<>>),
	    {error, {banned, <<"Account is banned: ", Reason/binary>>}}
    end.

%%%===================================================================
%%% Managed resources
%%%
%%% A hook that crashes is skipped, which would let everyone in. So there is
%%% nothing in here that could.
%%%===================================================================

%% egssd_peer is who a client is to Kerberos, and whether that is the user (self)
%% or someone who acts for the user (service). Those who logged in any other way
%% don't have it. This has to remove it too, since a stream can start over with
%% someone else if SASL2 fails late.
c2s_auth_result(#{sasl_mech := <<"GSSAPI">>, lserver := LServer,
		  sasl2_extra_auth_info := {?MODULE, Role, Peer}} = State, true, User) ->
    case Role of
	service -> ?INFO_MSG("~ts acts for ~ts@~ts", [Peer, User, LServer]);
	self -> ok
    end,
    State#{egssd_peer => {Role, Peer}};
c2s_auth_result(State, true, _User) ->
    maps:remove(egssd_peer, State);
c2s_auth_result(State, _Failure, _User) ->
    State.

c2s_handle_bind({R, {ok, #{lang := Lang} = State}} = Acc) ->
    %% With Bind 2 nobody did this yet
    case jid:resourceprep(R) of
	error ->
	    {R, {error, xmpp:err_jid_malformed(), State}};
	Resource ->
	    case may_use(Resource, State) of
		true -> Acc;
		false -> {R, {error, xmpp:err_not_allowed(refusal(), Lang), State}}
	    end
    end;
c2s_handle_bind(Acc) ->
    Acc.

%% To resume a session is to have its resource
c2s_unbinded_packet(State, #sm_resume{} = Resume) ->
    case may_resume(Resume, State) of
	true -> State;
	false -> {stop, ejabberd_c2s:send(State, resume_refusal(Resume, State))}
    end;
c2s_unbinded_packet(State, _Pkt) ->
    State.

c2s_handle_sasl2_inline({State, Els, Results}) ->
    Els1 = allowed_inline(Els, State),
    case lists:keytake(sm_resume, 1, Els1) of
	{value, Resume, Els2} ->
	    case may_resume(Resume, State) of
		true -> {State, Els1, Results};
		false -> {State, Els2, [resume_refusal(Resume, State) | Results]}
	    end;
	false ->
	    {State, Els1, Results}
    end.

%% The rest has ways to get a token or to set a password, and with these a
%% service could come back as the user
allowed_inline(Els, #{egssd_peer := {service, _}}) ->
    [El || El <- Els, is_record(El, bind2_bind) orelse is_record(El, sm_resume)];
allowed_inline(Els, _State) ->
    Els.

may_resume(#sm_resume{previd = PrevID}, State) ->
    case mod_stream_mgmt:decode_id(PrevID) of
	{ok, {Resource, _}} -> may_use(Resource, State);
	%% mod_stream_mgmt knows what to say to that
	error -> true
    end.

resume_refusal(#sm_resume{xmlns = Xmlns}, #{lang := Lang}) ->
    #sm_failed{reason = 'not-allowed', text = xmpp:mk_text(refusal(), Lang), xmlns = Xmlns}.

refusal() ->
    ?T("This resource is reserved").

%% Managed resources are for their principal, and the others are for the user.
%% An empty one is one of the others: we are to make something up.
may_use(Resource, #{lserver := LServer} = State) ->
    Owner = owner(string:casefold(Resource), managed_resources(LServer)),
    case {Owner, maps:get(egssd_peer, State, undefined)} of
	{none, {service, _}} -> false;
	{none, _} -> true;
	{Principal, {_, Principal}} -> true;
	{_, _} -> false
    end.

%% There is at most one, see mod_opt_type/1
owner(Resource, Managed) ->
    case [Principal || {Prefix, Principal} <- maps:to_list(Managed), starts_with(Resource, Prefix)] of
	[Principal | _] -> Principal;
	[] -> none
    end.

starts_with(Text, Prefix) ->
    binary:longest_common_prefix([Text, Prefix]) == byte_size(Prefix).

managed_resources(Host) ->
    case mod_opts(Host) of
	#{managed_resources := Managed} -> Managed;
	undefined -> #{}
    end.

%%%===================================================================
%%% LDAP and PostgreSQL
%%%===================================================================

%% The tls_options for eldap_pool, with GSSAPI instead of an anonymous bind
-spec ldap_opts(binary(), eldap_config()) -> tlsopts().
ldap_opts(Host, #eldap_config{dn = <<>>, tls_options = TLSOpts}) ->
    case mod_opts(Host) of
	#{} ->
	    CAFile = cacertfile(proplists:get_value(tls_cacertfile, TLSOpts)),
	    %% The first one counts
	    [{gssapi, fun(Server) -> ldap_fun(Host, Server) end},
	     {tls_verify, hard}, {tls_cacertfile, CAFile} | TLSOpts];
	undefined ->
	    TLSOpts
    end;
ldap_opts(_Host, #eldap_config{tls_options = TLSOpts}) ->
    TLSOpts.

ldap_fun(Host, Server) ->
    fun(<<>>) ->
	    case mod_opts(Host) of
		#{ldap_principal := undefined} ->
		    client_start(new_sasl_client, {hostbased, <<"ldap@", Server/binary>>});
		#{ldap_principal := Target} ->
		    client_start(new_sasl_client, Target);
		undefined ->
		    {error, not_configured}
	    end
    end.

%% Options for pgsql:connect/1, none unless sql_gssapi is set
-spec pgsql_opts(binary()) -> [{gssapi, fun()}].
pgsql_opts(Host) ->
    case mod_opts(Host) of
	#{sql_gssapi := true} ->
	    Server = ejabberd_option:sql_server(Host),
	    Target = {hostbased, <<"postgres@", Server/binary>>},
	    [{gssapi, fun(<<>>) -> client_start(new_client, Target) end}];
	_ ->
	    []
    end.

client_start(New, Target) ->
    %% Too early for start/2 to have done this
    case application:ensure_all_started(egssd) of
	{ok, _} ->
	    case egssd:New(Target) of
		{ok, Context} -> client_step(Context, <<>>);
		{error, _} = Error -> Error
	    end;
	{error, _} = Error ->
	    Error
    end.

client_step(Context, ServerIn) ->
    case egssd:step(Context, ServerIn) of
	{continue, ClientOut} ->
	    {continue, ClientOut, fun(Next) -> client_step(Context, Next) end};
	{ok, _, ClientOut} ->
	    {ok, ClientOut};
	{error, _} = Error ->
	    Error
    end.
