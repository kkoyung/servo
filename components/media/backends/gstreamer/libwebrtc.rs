/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

use libwebrtc::peer_connection_factory::PeerConnectionFactory;
use libwebrtc::peer_connection::PeerConnection;
use servo_media_streams::registry::MediaStreamId;
use servo_media_webrtc::datachannel::{DataChannelId, DataChannelMessage, DataChannelInit};
use servo_media_webrtc::thread::InternalEvent;
use servo_media_webrtc::{WebRtcResult, SessionDescription, WebRtcDataChannelResult, BundlePolicy, IceCandidate, WebRtcControllerBackend, WebRtcController, WebRtcSignaller, WebRtcError};

pub struct LibwebrtcWebRtcController {
    /// Signaller used to trigger callback functions at script thread.
    signaller: Box<dyn WebRtcSignaller>,
    /// Controller containing an event loop that listen events from script thread.
    controller: WebRtcController,
    /// libwebrtc's PeerConnection
    peer_connection: PeerConnection,
}

impl WebRtcControllerBackend for LibwebrtcWebRtcController {
    fn configure(&mut self, _: &str, _: BundlePolicy) -> WebRtcResult {
        Ok(())
    }

    fn set_remote_description(
        &mut self,
        _: SessionDescription,
        _: Box<dyn FnOnce() + Send + 'static>,
    ) -> WebRtcResult {
        Ok(())
    }

    fn set_local_description(
        &mut self,
        _: SessionDescription,
        _: Box<dyn FnOnce() + Send + 'static>,
    ) -> WebRtcResult {
        Ok(())
    }

    fn add_ice_candidate(&mut self, _: IceCandidate) -> WebRtcResult {
        Ok(())
    }

    fn create_offer(
        &mut self,
        _: Box<dyn FnOnce(SessionDescription) + Send + 'static>,
    ) -> WebRtcResult {
        Ok(())
    }

    fn create_answer(
        &mut self,
        _: Box<dyn FnOnce(SessionDescription) + Send + 'static>,
    ) -> WebRtcResult {
        Ok(())
    }

    fn add_stream(&mut self, _: &MediaStreamId) -> WebRtcResult {
        Ok(())
    }

    fn create_data_channel(&mut self, _: &DataChannelInit) -> WebRtcDataChannelResult {
        Ok(0)
    }

    fn close_data_channel(&mut self, _: &DataChannelId) -> WebRtcResult {
        Ok(())
    }

    fn send_data_channel_message(
        &mut self,
        _: &DataChannelId,
        _: &DataChannelMessage,
    ) -> WebRtcResult {
        Ok(())
    }

    fn internal_event(&mut self, _: InternalEvent) -> WebRtcResult {
        Ok(())
    }

    fn quit(&mut self) {}
}

pub fn construct(
    signaller: Box<dyn WebRtcSignaller>,
    controller: WebRtcController,
) -> Result<LibwebrtcWebRtcController, WebRtcError> {
    let peer_connection_factory = PeerConnectionFactory::default();
    let peer_connection = peer_connection_factory
        .create_peer_connection(Default::default())
        .map_err(|_| WebRtcError::Backend("Failed to create PeerConnection in libwebrtc".into()))?;

    Ok(LibwebrtcWebRtcController {
        signaller,
        controller,
        peer_connection,
    })
}
