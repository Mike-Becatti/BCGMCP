from dataclasses import replace
from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4

from home_mcp_server.integrations.calendar.icloud_https import EnrolledCalendar, enrolled_resolver
from home_mcp_server.integrations.calendar.models import CalendarError, Provider
from home_mcp_server.security.contracts import SecretValue
from home_mcp_server.security.models import SharingScope
from tests.integrations.calendar.test_caldav import COLLECTION, RESOURCE
from tests.integrations.calendar.test_google import source


class Wire(TestCase):
    def setUp(self):
        template = source()
        account = replace(template.account, provider=Provider.ICLOUD, credential=replace(template.account.credential,
                          owner_principal_id=None, service_account_id=uuid4()))
        self.source = replace(template, account=account, owner_principal_id=uuid4(), provider_calendar_id=COLLECTION,
                              provider_can_write=True, sharing_scope=SharingScope.HOUSEHOLD)
        self.calendar = self.enroll(self.source)
        connection = patch("home_mcp_server.integrations.calendar.icloud_https.HTTPSConnection")
        self.socket = connection.start()
        self.addCleanup(connection.stop)
        self.response = self.socket.return_value.getresponse.return_value.__enter__.return_value

    def enroll(self, calendar):
        return EnrolledCalendar(calendar, SecretValue(b"synthetic"), SecretValue(b"sample"))

    def test_ownership_and_collection_pins(self):
        resolve = enrolled_resolver([self.calendar])
        self.assertIs(resolve(self.source.account.household_id, self.source.owner_principal_id), self.calendar)
        with self.assertRaises(KeyError):
            resolve(self.source.account.household_id, uuid4())
        with self.assertRaises(CalendarError):
            enrolled_resolver([self.calendar, self.enroll(replace(self.source, owner_principal_id=uuid4(), source_id=uuid4()))])
        for url in (COLLECTION, COLLECTION + "../other/a.ics", COLLECTION + "a%2fb.ics",
                    RESOURCE + "?x", RESOURCE.replace("family", "other"), RESOURCE.replace("p42", "p43")):
            with self.assertRaises(CalendarError):
                self.calendar.send_once(url=url, method="DELETE", condition={"If-Match": '"1"'}, body=None)
        for condition in ({}, {"If-Match": "*"}, {"If-None-Match": "*"}, {"If-Match": 'W/"1"'}):
            with self.assertRaises(CalendarError):
                self.calendar.send_once(url=RESOURCE, method="DELETE", condition=condition, body=None)
        self.socket.assert_not_called()

    def test_conditional_write_once_and_no_redirect(self):
        self.response.status = 204
        send = self.calendar.send_once
        self.assertEqual(send(url=RESOURCE, method="DELETE", condition={"If-Match": '"1"'}, body=None), 204)
        call = self.socket.return_value.request.call_args
        self.assertEqual(call.args, ("DELETE", "/123/calendars/family/a.ics"))
        self.assertEqual(call.kwargs["headers"]["If-Match"], '"1"')
        self.response.status = 307
        with self.assertRaises(CalendarError):
            send(url=RESOURCE, method="PUT", condition={"If-None-Match": "*"}, body=b"synthetic")
        self.assertEqual(self.socket.call_count, 2)
        self.response.read1.assert_not_called()

    def test_get_bounded_content(self):
        self.response.status = 200
        self.response.getheader.side_effect = ["identity", '"1"']
        self.response.length = 0
        self.response.read1.side_effect = [b"synthetic", b""]
        self.assertEqual(self.calendar.reader.get_resource(RESOURCE).calendar_data, "synthetic")
        self.response.getheader.side_effect = ["identity"]
        self.response.read1.side_effect = [b"x" * 1048577]
        with self.assertRaises(CalendarError):
            self.calendar.reader.get_resource(RESOURCE)
