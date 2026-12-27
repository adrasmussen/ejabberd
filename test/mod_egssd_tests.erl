-module(mod_egssd_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("xmpp/include/xmpp.hrl").

-define(HOST, <<"example.org">>).
-define(PALWORLD, <<"palworld/games.example.org@EXAMPLE.ORG">>).
-define(TERRARIA, <<"terraria/games.example.org@EXAMPLE.ORG">>).

managed_resources_test_() ->
    {setup,
     fun() ->
	     {ok, _} = application:ensure_all_started(stringprep),
	     Validate = mod_egssd:mod_opt_type(managed_resources),
	     Managed = Validate([{<<"PalWorld">>, ?PALWORLD}, {<<"terraria">>, ?TERRARIA}]),
	     meck:new(ejabberd_option, [no_link]),
	     meck:expect(ejabberd_option, modules,
			 fun(?HOST) -> [{mod_egssd, #{managed_resources => Managed}, 1}] end),
	     meck:new(ejabberd_c2s, [no_link]),
	     meck:expect(ejabberd_c2s, send, fun(State, Pkt) -> State#{sent => Pkt} end)
     end,
     fun(_) -> meck:unload([ejabberd_option, ejabberd_c2s]) end,
     [fun game/0,
      fun other_game/0,
      fun overlap/0,
      fun user/0,
      fun not_gssapi/0,
      fun unusable_resource/0,
      fun earlier_refusal/0,
      fun resume/0,
      fun sasl2_inline/0,
      fun someone_else_next/0]}.

game() ->
    State = state(service, ?PALWORLD),
    [?assert(may_bind(R, State)) || R <- [<<"palworld">>, <<"palworld.world1">>, <<"palworldish">>, <<"PALWORLD-1">>]],
    [?assertNot(may_bind(R, State)) || R <- [<<"phone">>, <<"palworl">>, <<"my-palworld">>, <<"terraria">>, <<>>]].

other_game() ->
    ?assert(may_bind(<<"terraria.world0">>, state(service, ?TERRARIA))),
    ?assertNot(may_bind(<<"palworld">>, state(service, ?TERRARIA))).

overlap() ->
    Validate = mod_egssd:mod_opt_type(managed_resources),
    [?assertError({_, _, _}, Validate([{A, ?PALWORLD}, {B, ?TERRARIA}]))
     || {A, B} <- [{<<"palworld">>, <<"PalWorld.world0">>}, {<<"palworld2">>, <<"palworld">>},
		   {<<"palworld">>, <<"PALWORLD">>}]],
    ?assertEqual(2, maps:size(Validate([{<<"palworld1">>, ?PALWORLD}, {<<"palworld2">>, ?TERRARIA}]))).

user() -> only_others(state(self, <<"alice@EXAMPLE.ORG">>)).

not_gssapi() -> only_others(state()).

only_others(State) ->
    [?assert(may_bind(R, State)) || R <- [<<"phone">>, <<"palworl">>, <<"my-palworld">>, <<>>]],
    %% The last one starts with a fullwidth letter, which resourceprep makes a p
    [?assertNot(may_bind(R, State)) || R <- [<<"palworld">>, <<"PalWorld">>, <<"palworld.x">>,
					     <<"palworldish">>, <<"terraria">>, <<"ｐalworld"/utf8>>]].

unusable_resource() ->
    ?assertMatch({_, {error, #stanza_error{reason = 'jid-malformed'}, _}},
		 mod_egssd:c2s_handle_bind({<<"a", 0, "b">>, {ok, state()}})).

earlier_refusal() ->
    Acc = {<<"phone">>, {error, xmpp:err_conflict(), state()}},
    ?assertEqual(Acc, mod_egssd:c2s_handle_bind(Acc)).

resume() ->
    Game = state(service, ?PALWORLD),
    User = state(self, <<"alice@EXAMPLE.ORG">>),
    ?assertEqual(Game, mod_egssd:c2s_unbinded_packet(Game, resume_of(<<"palworld">>))),
    ?assertEqual(User, mod_egssd:c2s_unbinded_packet(User, resume_of(<<"phone">>))),
    [?assertMatch({stop, #{sent := #sm_failed{reason = 'not-allowed'}}},
		  mod_egssd:c2s_unbinded_packet(State, resume_of(R)))
     || {State, R} <- [{Game, <<"phone">>}, {User, <<"palworld">>}, {state(), <<"palworld">>}]].

sasl2_inline() ->
    Bind = #bind2_bind{tag = <<"palworld">>},
    Token = #fast_request_token{mech = <<"HT-SHA-256-NONE">>},
    Upgrade = #sasl_upgrade{cdata = <<"UPGR-SCRAM-SHA-256">>},
    Phone = resume_of(<<"phone">>),
    Game = state(service, ?PALWORLD),
    ?assertMatch({Game, [Bind], [#sm_failed{reason = 'not-allowed'}]},
		 mod_egssd:c2s_handle_sasl2_inline({Game, [Token, Phone, Upgrade, Bind], []})),
    User = {state(self, <<"alice@EXAMPLE.ORG">>), [Token, Phone, Upgrade, Bind], []},
    ?assertEqual(User, mod_egssd:c2s_handle_sasl2_inline(User)).

%% The stream starts over, and what is known of the first one has to go
someone_else_next() ->
    Game = state(service, ?PALWORLD),
    User = mod_egssd:c2s_auth_result(Game#{sasl_mech => <<"PLAIN">>}, true, <<"alice">>),
    ?assertNot(may_bind(<<"palworld">>, User)),
    ?assert(may_bind(<<"phone">>, User)).

may_bind(Resource, State) ->
    case mod_egssd:c2s_handle_bind({Resource, {ok, State}}) of
	{Resource, {ok, State}} -> true;
	{Resource, {error, #stanza_error{reason = 'not-allowed'}, State}} -> false
    end.

resume_of(Resource) ->
    #sm_resume{previd = misc:term_to_base64({Resource, <<"12345678">>}), h = 0, xmlns = ?NS_STREAM_MGMT_3}.

state() ->
    #{lserver => ?HOST, lang => <<"en">>}.

state(Role, Principal) ->
    mod_egssd:c2s_auth_result(
      (state())#{sasl_mech => <<"GSSAPI">>, sasl2_extra_auth_info => {mod_egssd, Role, Principal}},
      true, <<"alice">>).
