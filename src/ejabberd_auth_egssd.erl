%%%-------------------------------------------------------------------
%%% auth_method: egssd
%%%
%%% Passwords are for the KDC to check, and whether there is such a user is
%%% for the directory to say. The settings are those of mod_egssd.
%%%-------------------------------------------------------------------

-module(ejabberd_auth_egssd).

-behaviour(ejabberd_auth).

-export([start/1, stop/1, plain_password_required/1, store_type/1,
	 check_password/4, user_exists/2]).

-include("logger.hrl").

start(_Host) -> ok.

stop(_Host) -> ok.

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

user_exists(User, Host) ->
    try egssd:user_exists(User, mod_egssd:opts(Host)) of
	{ok, Exists} ->
	    {cache, Exists};
	{error, Reason} ->
	    ?ERROR_MSG("Can't look for ~ts@~ts: ~p", [User, Host, Reason]),
	    {nocache, {error, db_failure}}
    catch
	Class:_ -> {nocache, failed(Class, Host, {error, db_failure})}
    end.

%% The stack trace may have a password in it
failed(Class, Host, Result) ->
    ?ERROR_MSG("egssd failed (~p), is mod_egssd configured for ~ts?", [Class, Host]),
    Result.
