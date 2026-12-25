%%%-------------------------------------------------------------------
%%% auth_method: egssd
%%%
%%% Passwords are for the KDC to check, with the settings of mod_egssd. Who the
%%% users are is for the directory to say, and ejabberd_auth_ldap asks it.
%%%-------------------------------------------------------------------

-module(ejabberd_auth_egssd).

-behaviour(ejabberd_auth).

-export([start/1, stop/1, reload/1, plain_password_required/1, store_type/1,
	 check_password/4, user_exists/2, get_users/2, count_users/2]).

-include("logger.hrl").

%% These fail if ejabberd_auth_ldap is another auth_method of this host, and
%% then it doesn't matter who starts it
start(Host) -> ejabberd_auth_ldap:start(Host).

stop(Host) -> ejabberd_auth_ldap:stop(Host).

reload(Host) -> ejabberd_auth_ldap:reload(Host).

plain_password_required(_Host) -> true.

store_type(_Host) -> external.

%% Never cached, since that would keep the password in a table, and would keep
%% it working for a while after a change
check_password(User, AuthzId, Host, Password)
  when AuthzId == <<>>; AuthzId == User ->
    try egssd:checkpw(User, Password, mod_egssd:opts(Host)) of
	{ok, _Principal} ->
	    {nocache, true};
	{error, invalid_credentials} ->
	    {nocache, false};
	{error, Reason} ->
	    ?ERROR_MSG("Can't check the password of ~ts@~ts: ~p", [User, Host, Reason]),
	    {nocache, false}
    catch
	Class:_ -> {nocache, failed(Class, Host, false)}
    end;
check_password(_User, _AuthzId, _Host, _Password) ->
    {nocache, false}.

user_exists(User, Host) -> ejabberd_auth_ldap:user_exists(User, Host).

get_users(Host, Opts) -> ejabberd_auth_ldap:get_users(Host, Opts).

count_users(Host, Opts) -> ejabberd_auth_ldap:count_users(Host, Opts).

%% The stack trace may have a password in it
failed(Class, Host, Result) ->
    ?ERROR_MSG("egssd failed (~p), is mod_egssd configured for ~ts?", [Class, Host]),
    Result.
