from dataclasses import FrozenInstanceError, fields, replace
from pathlib import Path
import socket
import unittest
from unittest.mock import patch
from uuid import UUID

from home_mcp_server.integrations.calendar import google_oauth_contracts as contract
from home_mcp_server.integrations.calendar.models import CalendarError
from home_mcp_server.security import source_bindings


CLIENT = "synthetic-client.apps.googleusercontent.com"


def account(**changes):
    values=dict(account_id=UUID(int=101),household_id=UUID(int=102),
                provider_account_key="synthetic-provider-account",account_version=1)
    values.update(changes)
    return contract.GoogleAccountMetadata(**values)


def choice(identifier="synthetic-calendar",**changes):
    values=dict(account=account(),provider_calendar_id=identifier,label="Synthetic calendar",
                timezone_name="America/New_York",access_role=contract.GoogleCalendarRole.READER)
    values.update(changes)
    return contract.CalendarChoice(**values)


def preference(**changes):
    values=dict(household_id=UUID(int=102),account_id=UUID(int=101),member_id=UUID(int=103),
                provider_calendar_id="synthetic-calendar")
    values.update(changes)
    return contract.FamilyCalendarAccessDraft(**values)


class GoogleOAuthContractTests(unittest.TestCase):
    def setUp(self):
        for name in ("create_connection","getaddrinfo"):
            guard=patch.object(socket,name,side_effect=AssertionError("network forbidden"))
            guard.start()
            self.addCleanup(guard.stop)

    def test_module_origins_are_this_checkout_not_an_installed_copy(self):
        root=Path(__file__).resolve().parents[3]
        self.assertEqual(Path(contract.__file__).resolve(),root/"home_mcp_server/integrations/calendar/google_oauth_contracts.py")
        self.assertEqual(Path(source_bindings.__file__).resolve(),root/"home_mcp_server/security/source_bindings.py")

    def test_unselected_default_has_no_client_callback_or_readiness(self):
        profile=contract.OAuthClientProfile()
        self.assertIs(profile.flow,contract.OAuthFlow.UNSELECTED)
        self.assertIsNone(profile.client_id)
        self.assertIsNone(profile.redirect_uri)
        self.assertEqual(profile.scopes,contract.READ_SCOPES)
        self.assertFalse(hasattr(profile,"enabled"))
        self.assertFalse(hasattr(profile,"ready"))
        with self.assertRaises(CalendarError):
            contract.OAuthClientProfile(client_id=CLIENT)
        with self.assertRaises(CalendarError):
            contract.OAuthClientProfile(redirect_uri="https://app.example/oauth/callback")

    def test_explicit_web_profile_and_exact_redirect_metadata(self):
        for redirect in ("https://app.example/oauth/google/callback","https://app.example:443/oauth/callback",
                         "https://synthetic-host.synthetic-tailnet.ts.net/oauth/callback"):
            profile=contract.OAuthClientProfile(contract.OAuthFlow.WEB_BACKEND,CLIENT,redirect)
            self.assertEqual(profile.redirect_uri,redirect)
        # Syntax acceptance is not Google acceptance, ownership, or implementation.
        self.assertEqual(len(fields(profile)),4)

    def test_desktop_profile_only_literal_loopback_explicit_port_and_path(self):
        for redirect in ("http://127.0.0.1:49152/oauth/callback","http://[::1]:49152/oauth/callback"):
            profile=contract.OAuthClientProfile(contract.OAuthFlow.DESKTOP_LOOPBACK,CLIENT,redirect)
            self.assertEqual(profile.redirect_uri,redirect)
        for redirect in ("http://localhost:49152/oauth/callback","http://127.0.0.2:49152/oauth/callback",
                         "https://127.0.0.1:49152/oauth/callback","http://127.0.0.1/oauth/callback",
                         "http://127.0.0.1:0/oauth/callback","http://127.0.0.1:65536/oauth/callback",
                         "http://127.0.0.1:49152","http://user@127.0.0.1:49152/oauth/callback"):
            with self.subTest(redirect=redirect),self.assertRaises(CalendarError):
                contract.OAuthClientProfile(contract.OAuthFlow.DESKTOP_LOOPBACK,CLIENT,redirect)

    def test_web_denies_nonhttps_ips_userinfo_fragments_query_and_ambiguous_paths(self):
        bad=("http://app.example/callback","https://127.0.0.1/callback","https://[::1]/callback",
             "https://localhost/callback","https://host.local/callback","https://user@app.example/callback",
             "https://@app.example/callback","https://app.example:444/callback","https://app.example/callback#",
             "https://app.example/callback?","https://app.example/callback?code=synthetic",
             "https://app.example/../callback","https://app.example/%2e%2e/callback",
             "https://app.example//callback","https://app.example\\evil/callback",
             "https://app.example/callback\r\nX:test","https://app.example/call back",
             "https://app.example/callback\u200b","https://äpp.example/callback",
             "https://APP.example/callback","https://-app.example/callback","https://app..example/callback")
        for redirect in bad:
            with self.subTest(redirect=redirect),self.assertRaises(CalendarError):
                contract.OAuthClientProfile(contract.OAuthFlow.WEB_BACKEND,CLIENT,redirect)

    def test_profile_type_client_id_and_length_denials(self):
        for flow in ("web_backend",True,None):
            with self.assertRaises(CalendarError):
                contract.OAuthClientProfile(flow,CLIENT,"https://app.example/callback")
        for identifier in (True,None,"", "not-a-google-client","a\n.apps.googleusercontent.com","a"*257):
            with self.assertRaises(CalendarError):
                contract.OAuthClientProfile(contract.OAuthFlow.WEB_BACKEND,identifier,"https://app.example/callback")
        with self.assertRaises(CalendarError):
            contract.OAuthClientProfile(contract.OAuthFlow.WEB_BACKEND,CLIENT,"https://app.example/"+"a"*2048)

    def test_readonly_scopes_mandatory_unique_enum_and_optional_openid(self):
        profile=contract.OAuthClientProfile(scopes=contract.READ_SCOPES+(contract.GoogleReadScope.OPENID,))
        self.assertEqual(len(profile.scopes),3)
        for scopes in ((),(contract.GoogleReadScope.EVENTS,),contract.READ_SCOPES*2,list(contract.READ_SCOPES),
                       tuple(scope.value for scope in contract.READ_SCOPES),
                       contract.READ_SCOPES+("https://www.googleapis.com/auth/calendar",),
                       contract.READ_SCOPES+("https://www.googleapis.com/auth/calendar.acls",),
                       contract.READ_SCOPES+("email",)):
            with self.subTest(scopes=scopes),self.assertRaises(CalendarError):
                contract.OAuthClientProfile(scopes=scopes)

    def test_account_metadata_requires_exact_nonzero_uuids_and_canonical_versions(self):
        self.assertEqual(account(account_version=contract.MAX_VERSION).account_version,source_bindings.MAX_BINDING_VERSION)
        for field in ("account_id","household_id"):
            for value in (UUID(int=0),str(UUID(int=1)),True,None):
                with self.assertRaises(CalendarError):
                    account(**{field:value})
        for version in (0,-1,True,1.0,"1",contract.MAX_VERSION+1):
            with self.assertRaises(CalendarError):
                account(account_version=version)
        self.assertFalse(hasattr(account(),"verified"))

    def test_opaque_metadata_nfc_controls_codepoints_and_utf8_bounds(self):
        for key in (""," padded","padded ","x\n", "x\u200b", "x\ud800", "e\u0301", "x"*1025):
            with self.subTest(key=repr(key)),self.assertRaises(CalendarError):
                account(provider_account_key=key)
        self.assertEqual(account(provider_account_key="é").provider_account_key,"é")
        label="\U0001f600"*128
        self.assertEqual(len(choice(label=label).label.encode("utf-8")),512)
        with self.assertRaises(CalendarError):
            choice(label=label+"x")
        identifier="\U0001f600"*1024
        self.assertEqual(len(choice(identifier).provider_calendar_id.encode("utf-8")),4096)
        with self.assertRaises(CalendarError):
            choice(identifier+"x")

    def test_aliases_cannot_be_choice_or_preference_id(self):
        for identifier in ("primary","PRIMARY","default","last-used"," primary","x\u200b"):
            for build in (lambda:choice(identifier),lambda:preference(provider_calendar_id=identifier)):
                with self.subTest(identifier=identifier),self.assertRaises(CalendarError):
                    build()

    def test_choice_labels_are_not_identity_and_ids_preserve_case(self):
        first=choice("Calendar-A")
        second=choice("calendar-a")
        batch=contract.CalendarChoiceBatch(account(),(first,second))
        self.assertEqual(len(batch.choices),2)
        self.assertEqual(first.label,second.label)
        self.assertNotEqual(first.provider_calendar_id,second.provider_calendar_id)

    def test_current_google_roles_metadata_not_home_permissions(self):
        expected={"owner","writer","reader","freeBusyReader","writerWithoutPrivateAccess"}
        self.assertEqual({role.value for role in contract.GoogleCalendarRole},expected)
        for role in contract.GoogleCalendarRole:
            value=choice(access_role=role)
            self.assertEqual(value.access_role,role)
            self.assertIs(preference().level,contract.FamilyCalendarAccess.HIDDEN)
        for role in ("owner","unknown",True,None):
            with self.assertRaises(CalendarError):
                choice(access_role=role)

    def test_choice_zone_is_lexical_metadata_not_database_verification(self):
        self.assertEqual(choice(timezone_name="Synthetic/Unknown").timezone_name,"Synthetic/Unknown")
        for zone in ("../UTC","/UTC","UTC+05:00","UTC ","localtime","posixrules","x"*129):
            with self.assertRaises(CalendarError):
                choice(timezone_name=zone)
        for label in ("", "x"*129, "e\u0301", "x\n"):
            with self.assertRaises(CalendarError):
                choice(label=label)

    def test_choice_batch_empty_exact_bound_duplicate_and_account_mismatch(self):
        self.assertEqual(contract.CalendarChoiceBatch(account(),()).choices,())
        choices=tuple(choice(f"synthetic-{i}") for i in range(64))
        self.assertEqual(len(contract.CalendarChoiceBatch(account(),choices).choices),64)
        for values in (choices+(choice("too-many"),),(choice(),choice(label="Other label")),
                       (choice(account=account(account_id=UUID(int=201))),),list(choices),(object(),)):
            with self.assertRaises(CalendarError):
                contract.CalendarChoiceBatch(account(),values)

    def test_arbitrary_iterables_not_consumed_or_converted(self):
        visited=[]
        def values():
            visited.append(True)
            yield choice()
        with self.assertRaises(CalendarError):
            contract.CalendarChoiceBatch(account(),values())
        self.assertEqual(visited,[])

    def test_explicit_preferences_are_requests_only_and_default_hidden(self):
        self.assertIs(preference().level,contract.FamilyCalendarAccess.HIDDEN)
        for level in contract.FamilyCalendarAccess:
            self.assertIs(preference(level=level).level,level)
        for level in ("details", "summary",True,None):
            with self.assertRaises(CalendarError):
                preference(level=level)
        for field in ("member_id","household_id","account_id"):
            with self.assertRaises(CalendarError):
                preference(**{field:UUID(int=0)})
        self.assertEqual({f.name for f in fields(preference())},
                         {"household_id","account_id","member_id","provider_calendar_id","level"})

    def test_closed_models_reject_secret_and_private_override_fields(self):
        with self.assertRaises(TypeError):
            contract.OAuthClientProfile(client_secret=object())
        with self.assertRaises(TypeError):
            contract.OAuthClientProfile(access_token=object())
        with self.assertRaises(TypeError):
            contract.FamilyCalendarAccessDraft(**{**vars_for_preference(),"private_override":True})
        with self.assertRaises(TypeError):
            contract.CalendarChoiceBatch(account(),(),complete=True)
        for model in (contract.OAuthClientProfile,contract.GoogleAccountMetadata,contract.CalendarChoice,
                      contract.CalendarChoiceBatch,contract.FamilyCalendarAccessDraft):
            self.assertFalse({f.name for f in fields(model)} & {"token","code","secret","refresh_token","client_secret","verified","grant"})

    def test_models_are_frozen_slotted_and_repr_excludes_account_metadata(self):
        for value in (contract.OAuthClientProfile(),account(),choice(),contract.CalendarChoiceBatch(account(),(choice(),)),preference()):
            self.assertFalse(hasattr(value,"__dict__"))
            with self.assertRaises((FrozenInstanceError,AttributeError,TypeError)):
                value.injected=True
            self.assertNotIn("synthetic",repr(value))
        with self.assertRaises(FrozenInstanceError):
            preference().level=contract.FamilyCalendarAccess.DETAILS

    def test_no_publisher_or_authorization_engine_is_exported(self):
        for name in ("ImmutableCredentialPublicationPlan","FamilyAccessDraftBatch","connect","authorize","publish","refresh"):
            self.assertFalse(hasattr(contract,name))


def vars_for_preference():
    return {field.name:getattr(preference(),field.name) for field in fields(preference())}


if __name__ == "__main__":
    unittest.main()
