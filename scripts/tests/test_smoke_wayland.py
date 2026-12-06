import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from smoke_wayland import rendered_bratsk_frame


class FrameEvidenceTests(unittest.TestCase):
    trace = '''
 -> xdg_wm_base#10.get_xdg_surface(new id xdg_surface#16, wl_surface#14)
 -> xdg_surface#16.get_toplevel(new id xdg_toplevel#17)
 -> xdg_toplevel#17.set_app_id("io.github.AlexeiSmol.bratsk")
 -> xdg_toplevel#17.set_title("Bratsk — клиент прокси-серверов")
 -> wl_surface#14.frame(new id wl_callback#30)
 -> wl_surface#14.attach(wl_buffer#32, 0, 0)
 -> wl_surface#14.commit()
 wl_callback#30.done(1094640)
'''

    def test_wayland_log_formats(self):
        for marker in ('#', '@'):
            with self.subTest(marker=marker):
                self.assertTrue(rendered_bratsk_frame(self.trace.replace('#', marker)))

    def test_unrelated_callback_is_not_frame_evidence(self):
        self.assertFalse(rendered_bratsk_frame(self.trace.replace('wl_callback#30.done', 'wl_callback#99.done')))

    def test_another_surface_is_not_bratsk(self):
        self.assertFalse(rendered_bratsk_frame(self.trace.replace('wl_surface#14.frame', 'wl_surface#99.frame')))

    def test_buffer_without_commit_is_not_presented(self):
        self.assertFalse(rendered_bratsk_frame(self.trace.replace(' -> wl_surface#14.commit()', '')))

    def test_null_buffer_is_not_rendered(self):
        self.assertFalse(rendered_bratsk_frame(self.trace.replace('wl_buffer#32', 'nil')))

    def test_callback_before_commit_is_not_evidence(self):
        early = self.trace.replace(' wl_callback#30.done(1094640)', '')
        early = early.replace(' -> wl_surface#14.commit()', ' wl_callback#30.done(100)\n -> wl_surface#14.commit()')
        self.assertFalse(rendered_bratsk_frame(early))

    def test_wrong_desktop_app_id_fails(self):
        self.assertFalse(rendered_bratsk_frame(self.trace.replace('io.github.AlexeiSmol.bratsk', 'another.app')))

    def test_different_window_title_is_not_bratsk(self):
        self.assertFalse(rendered_bratsk_frame(self.trace.replace('Bratsk', 'Other app')))

    scale_event = '''
 -> wp_fractional_scale_manager_v1#11.get_fractional_scale(new id wp_fractional_scale_v1#36, wl_surface#14)
 wp_fractional_scale_v1#36.preferred_scale(180)
'''

    def test_frame_after_fractional_scale(self):
        trace = self.trace.replace(' -> wl_surface#14.frame', self.scale_event + ' -> wl_surface#14.frame')
        for marker in ('#', '@'):
            self.assertTrue(rendered_bratsk_frame(trace.replace('#', marker), fractional_scale=180))
        self.assertFalse(rendered_bratsk_frame(trace, fractional_scale=150))

    def test_fractional_scale_of_another_surface_is_not_evidence(self):
        event = self.scale_event.replace('wl_surface#14', 'wl_surface#99')
        self.assertFalse(rendered_bratsk_frame(event + self.trace, fractional_scale=180))

    def test_old_frame_before_scale_event_is_not_evidence(self):
        self.assertFalse(rendered_bratsk_frame(self.trace + self.scale_event, fractional_scale=180))
        trace = self.trace.replace(' wl_callback#30.done', self.scale_event + ' wl_callback#30.done')
        self.assertFalse(rendered_bratsk_frame(trace, fractional_scale=180))

    def test_scale_requires_a_new_buffer_and_commit(self):
        trace = self.trace.replace(' -> wl_surface#14.commit()', self.scale_event + ' -> wl_surface#14.commit()')
        self.assertFalse(rendered_bratsk_frame(trace, fractional_scale=180))

    def test_frame_must_follow_requested_line(self):
        self.assertFalse(rendered_bratsk_frame(self.trace, after_line=len(self.trace.splitlines())))


if __name__ == '__main__':
    unittest.main()
