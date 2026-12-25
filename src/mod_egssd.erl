%%%-------------------------------------------------------------------
%%% Kerberos by way of egssd: its settings, and the two places in which
%%% ejabberd itself speaks GSSAPI, SASL with clients and logging in to
%%% PostgreSQL. For passwords see ejabberd_auth_egssd.
%%%
%%% Neither xmpp nor p1_pgsql know about egssd. They get a fun that turns what
%%% the peer sent into what to answer and another fun, until it's over.
%%%-------------------------------------------------------------------

-module(mod_egssd).

-behaviour(gen_mod).

%% gen_mod
-export([start/2, stop/1, reload/3, depends/2, mod_opt_type/1, mod_options/1, mod_doc/0]).
%% For everyone who wants to use the functions in egssd
-export([opts/1]).
%% ejabberd_c2s and ejabberd_sql
-export([sasl_fun/1, pgsql_opts/1]).

-include("logger.hrl").
-include("translate.hrl").

%%%===================================================================
%%% gen_mod
%%%===================================================================
start(Host, _Opts) ->
    case ldap_uid(Host) of
	{ok, _} ->
	    case application:ensure_all_started(egssd) of
		{ok, _} -> warn(Host);
		{error, _} = Error -> Error
	    end;
	{error, _} = Error ->
	    ?ERROR_MSG("mod_egssd: ldap_uids for ~ts has to be a single "
		       "attribute, without a format", [Host]),
	    Error
    end.

%% Other hosts may be using it, and it does nothing by itself
stop(_Host) -> ok.

%% Nobody holds on to the options
reload(Host, _NewOpts, _OldOpts) -> warn(Host).

depends(_Host, _Opts) -> [].

mod_opt_type(server_principal) -> principal();
mod_opt_type(client_principal) -> principal();
mod_opt_type(realm) -> econf:non_empty(econf:binary());
mod_opt_type(ldap_principal) -> principal();
mod_opt_type(sql_gssapi) -> econf:bool();
mod_opt_type(user_class) -> econf:non_empty(econf:binary());
mod_opt_type(group_class) -> econf:non_empty(econf:binary());
mod_opt_type(group_attr) -> econf:non_empty(econf:binary());
mod_opt_type(member_attr) -> econf:non_empty(econf:binary());
mod_opt_type(member_type) -> econf:enum([dn, name]).

principal() -> econf:binary("^[^@]+@[^@]+$").

%% Those without a default are required
mod_options(_Host) ->
    [server_principal,
     {client_principal, undefined},
     {realm, undefined},
     {ldap_principal, undefined},
     {sql_gssapi, false},
     {user_class, undefined},
     {group_class, undefined},
     {group_attr, undefined},
     {member_attr, undefined},
     {member_type, undefined}].

mod_doc() ->
    #{desc =>
	  [?T("Kerberos authentication, by way of egssd: the SASL mechanism "
	      "GSSAPI for clients that use TLS, with any 'auth_method', "
	      "passwords and users with 'auth_method: egssd', "
	      "and GSSAPI for connections to PostgreSQL."), "",
	   ?T("The directory is the one in the toplevel options 'ldap_servers', "
	      "'ldap_base' and so on. Certificates are always verified, and "
	      "'ldap_rootdn' and 'ldap_password' are not used.")],
      opts =>
	  [{server_principal,
	    #{value => ?T("Principal"),
	      desc => ?T("Who we are to our users, with the realm.")}},
	   {client_principal,
	    #{value => ?T("Principal"),
	      desc => ?T("Who we are to the LDAP and PostgreSQL servers, with the realm.")}},
	   {realm,
	    #{value => ?T("Realm"),
	      desc => ?T("Where our users are. The default is the realm of 'server_principal'.")}},
	   {ldap_principal,
	    #{value => ?T("Principal"),
	      desc => ?T("Who the LDAP server is, if not ldap/hostname.")}},
	   {sql_gssapi,
	    #{value => "true | false",
	      desc => ?T("Whether to log in to PostgreSQL as 'client_principal', with "
			 "the role in 'sql_username'. The server has to be "
			 "postgres/hostname, for the hostname in 'sql_server'. "
			 "'sql_password' is not used, and a server that doesn't ask for "
			 "GSSAPI is refused. This proves who the server is, but does not "
			 "protect the connection: use 'sql_ssl' and 'sql_ssl_verify'. "
			 "The default is 'false'.")}},
	   {user_class,
	    #{value => ?T("ObjectClass"),
	      desc => ?T("What a user is to the directory. The default is 'posixAccount'.")}},
	   {group_class,
	    #{value => ?T("ObjectClass"),
	      desc => ?T("What a group is to the directory. The default is 'groupOfNames'.")}},
	   {group_attr,
	    #{value => ?T("Attribute"),
	      desc => ?T("Where a group has its name. The default is 'cn'.")}},
	   {member_attr,
	    #{value => ?T("Attribute"),
	      desc => ?T("Where a group has its members. The default is 'member'.")}},
	   {member_type,
	    #{value => "dn | name",
	      desc => ?T("What a group has for members. The default is 'dn'.")}}],
      example =>
	  ["auth_method: [egssd]",
	   "ldap_servers: [ldap.example.com]",
	   "ldap_encrypt: tls",
	   "ldap_base: \"dc=example,dc=com\"",
	   "modules:",
	   "  mod_egssd:",
	   "    server_principal: xmpp/chat.example.com@EXAMPLE.COM",
	   "    client_principal: svc-ejabberd@EXAMPLE.COM"]}.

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
	      client_principal => Opt(client_principal),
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
    {ok, Uid} = ldap_uid(Host),
    defined(#{hosts => ejabberd_option:ldap_servers(Host) ++ ejabberd_option:ldap_backups(Host),
	      port => ejabberd_option:ldap_port(Host),
	      tls => tls(Host),
	      tls_opts => tls_opts(Host),
	      base => ejabberd_option:ldap_base(Host),
	      service => Opt(ldap_principal),
	      user_attr => Uid,
	      user_class => Opt(user_class),
	      group_class => Opt(group_class),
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
     || {Key, Value} <- [{cacertfile, ejabberd_option:ldap_tls_cacertfile(Host)},
			 {certfile, ejabberd_option:ldap_tls_certfile(Host)},
			 {depth, ejabberd_option:ldap_tls_depth(Host)}],
	Value /= undefined].

ldap_uid(Host) ->
    case ejabberd_option:ldap_uids(Host) of
	[{Uid, <<"%u">>}] -> {ok, Uid};
	[{Uid}] -> {ok, Uid};
	Other -> {error, {unsupported, {ldap_uids, Other}}}
    end.

defined(Map) ->
    maps:filter(fun(_, Value) -> Value /= undefined end, Map).

warn(Host) ->
    case {tls(Host), ejabberd_option:ldap_base(Host)} of
	{none, Base} when Base /= <<>> ->
	    ?WARNING_MSG("mod_egssd: ldap_encrypt is none for ~ts, anyone on "
			 "the network can forge what LDAP says", [Host]);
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
	{ok, #{identity := User}, <<>>} ->
	    {ok, User, ejabberd_auth_egssd};
	{error, Reason} ->
	    {error, explain(Reason)}
    end.

%% These end up both in the log and with the client, who gets to know no more
%% than it has to
explain({unauthorized, {banned, Reason}}) ->
    {'account-disabled', Reason};
explain({unauthorized, authzid}) ->
    {'invalid-authzid', <<"Not allowed to act as someone else">>};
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

authorize(Peer, AuthzId, Host, Opts) ->
    SameUser = egssd:same_user(realm(Opts)),
    case SameUser(Peer, localpart(AuthzId, Host)) of
	{ok, User} ->
	    %% Kerberos has Alice and alice, XMPP doesn't
	    case jid:nodeprep(User) of
		User -> check_ban(User, Host);
		_ -> {error, not_a_localpart}
	    end;
	{error, _} = Error ->
	    Error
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
check_ban(User, Host) ->
    case mod_admin_extra:get_ban_details(User, Host) of
	[] ->
	    {ok, User};
	Details ->
	    Reason = proplists:get_value("reason", Details, <<>>),
	    {error, {banned, <<"Account is banned: ", Reason/binary>>}}
    end.

%%%===================================================================
%%% PostgreSQL
%%%===================================================================

%% Options for pgsql:connect/1, none unless sql_gssapi is set
-spec pgsql_opts(binary()) -> [{gssapi, fun()} | {server_name_indication, string()}].
pgsql_opts(Host) ->
    case mod_opts(Host) of
	#{sql_gssapi := true} = Opts ->
	    Server = ejabberd_option:sql_server(Host),
	    Target = {hostbased, <<"postgres@", Server/binary>>},
	    [{gssapi, fun(<<>>) -> pgsql_start(Target, Opts) end},
	     %% p1_pgsql has ssl compare the certificate with the IP address
	     {server_name_indication, binary_to_list(Server)}];
	_ ->
	    []
    end.

pgsql_start(Target, Opts) ->
    %% Too early for start/2 to have done this
    case application:ensure_all_started(egssd) of
	{ok, _} ->
	    case egssd:new_client(Target, defined(maps:with([client_principal], Opts))) of
		{ok, Context} -> pgsql_step(Context, <<>>);
		{error, _} = Error -> Error
	    end;
	{error, _} = Error ->
	    Error
    end.

pgsql_step(Context, ServerIn) ->
    case egssd:step(Context, ServerIn) of
	{continue, ClientOut} ->
	    {continue, ClientOut, fun(Next) -> pgsql_step(Context, Next) end};
	{ok, _, ClientOut} ->
	    {ok, ClientOut};
	{error, _} = Error ->
	    Error
    end.
