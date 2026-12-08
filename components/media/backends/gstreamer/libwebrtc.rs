/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

use futures::executor::block_on;
use libwebrtc::peer_connection_factory::PeerConnectionFactory;
use libwebrtc::peer_connection::{AnswerOptions, OfferOptions, PeerConnection};
use libwebrtc::session_description::SdpType as LibSdpType;
use libwebrtc::session_description::SessionDescription as LibSessionDescription;
use servo_media_streams::registry::MediaStreamId;
use servo_media_webrtc::datachannel::{DataChannelId, DataChannelMessage, DataChannelInit};
use servo_media_webrtc::thread::InternalEvent;
use servo_media_webrtc::{
    WebRtcControllerBackend, WebRtcController, WebRtcSignaller,
    WebRtcResult, WebRtcDataChannelResult,  WebRtcError,
    SessionDescription as ServoSessionDescription,
    SdpType as ServoSdpType,
    BundlePolicy, IceCandidate};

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
        description: ServoSessionDescription,
        failure_callback: Box<dyn FnOnce() + Send + 'static>,
        success_callback: Box<dyn FnOnce() + Send + 'static>,
    ) -> WebRtcResult {
        let sdp = &description.sdp;
        let type_ =  match description.type_ {
            ServoSdpType::Offer => LibSdpType::Offer,
            ServoSdpType::Pranswer => LibSdpType::PrAnswer,
            ServoSdpType::Answer => LibSdpType::Answer,
            ServoSdpType::Rollback => LibSdpType::Rollback,
        };
        let result = LibSessionDescription::parse(sdp, type_)
            .map_err(|error| WebRtcError::from(error))
            .and_then(|session_description| {
                block_on(self.peer_connection.set_remote_description(session_description))
                .map_err(|error| WebRtcError::from(error))
            });
        match &result {
            Ok(_) => success_callback(),
            Err(_) => failure_callback(),
        }

        Ok(())
    }

    fn set_local_description(
        &mut self,
        description: ServoSessionDescription,
        failure_callback: Box<dyn FnOnce() + Send + 'static>,
        success_callback: Box<dyn FnOnce() + Send + 'static>,
    ) -> WebRtcResult {
        let sdp = &description.sdp;
        let type_ =  match description.type_ {
            ServoSdpType::Offer => LibSdpType::Offer,
            ServoSdpType::Pranswer => LibSdpType::PrAnswer,
            ServoSdpType::Answer => LibSdpType::Answer,
            ServoSdpType::Rollback => LibSdpType::Rollback,
        };
        let result = LibSessionDescription::parse(sdp, type_)
            .map_err(|error| WebRtcError::from(error))
            .and_then(|session_description| {
                block_on(self.peer_connection.set_local_description(session_description))
                .map_err(|error| WebRtcError::from(error))
            });
        match &result {
            Ok(_) => success_callback(),
            Err(_) => failure_callback(),
        }

        Ok(())
    }

    fn add_ice_candidate(&mut self, _: IceCandidate) -> WebRtcResult {
        Ok(())
    }

    fn create_offer(
        &mut self,
        callback: Box<dyn FnOnce(ServoSessionDescription) + Send + 'static>,
    ) -> WebRtcResult {
        let session_description = block_on(
            self.peer_connection.create_offer(OfferOptions::default())
        ).map_err(|error| WebRtcError::from(error))?;

        callback(ServoSessionDescription {
            type_: match session_description.sdp_type() {
                LibSdpType::Offer => ServoSdpType::Offer,
                LibSdpType::PrAnswer => ServoSdpType::Pranswer,
                LibSdpType::Answer => ServoSdpType::Answer,
                LibSdpType::Rollback => ServoSdpType::Rollback,
            },
            sdp: session_description.to_string(),
        });

        Ok(())
    }

    fn create_answer(
        &mut self,
        callback: Box<dyn FnOnce(ServoSessionDescription) + Send + 'static>,
    ) -> WebRtcResult {
        let session_description = block_on(
            self.peer_connection.create_answer(AnswerOptions::default())
        ).map_err(|error| WebRtcError::from(error))?;

        callback(ServoSessionDescription {
            type_: match session_description.sdp_type() {
                LibSdpType::Offer => ServoSdpType::Offer,
                LibSdpType::PrAnswer => ServoSdpType::Pranswer,
                LibSdpType::Answer => ServoSdpType::Answer,
                LibSdpType::Rollback => ServoSdpType::Rollback,
            },
            sdp: session_description.to_string(),
        });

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
