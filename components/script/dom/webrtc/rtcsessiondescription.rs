/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

use dom_struct::dom_struct;
use js::context::JSContext;
use js::rust::HandleObject;
use script_bindings::domstring::TracedDOMString;
use script_bindings::reflector::{Reflector, reflect_dom_object_with_proto};

use crate::dom::bindings::codegen::Bindings::RTCSessionDescriptionBinding::{
    RTCSdpType, RTCSessionDescriptionInit, RTCSessionDescriptionMethods,
};
use crate::dom::bindings::root::DomRoot;
use crate::dom::bindings::str::DOMString;
use crate::dom::window::Window;

#[dom_struct]
pub(crate) struct RTCSessionDescription {
    reflector: Reflector,
    /// <https://w3c.github.io/webrtc-pc/#dom-rtcsessiondescription-type>
    type_: RTCSdpType,
    /// <https://w3c.github.io/webrtc-pc/#dom-rtcsessiondescription-sdp>
    sdp: TracedDOMString,
}

impl RTCSessionDescription {
    pub(crate) fn new_inherited(description: &RTCSessionDescriptionInit) -> RTCSessionDescription {
        RTCSessionDescription {
            reflector: Reflector::new(),
            type_: description.type_,
            sdp: description.sdp.clone().traced(),
        }
    }

    pub(crate) fn new(
        cx: &mut JSContext,
        window: &Window,
        proto: Option<HandleObject>,
        description: &RTCSessionDescriptionInit,
    ) -> DomRoot<RTCSessionDescription> {
        reflect_dom_object_with_proto(
            cx,
            Box::new(RTCSessionDescription::new_inherited(description)),
            window,
            proto,
        )
    }
}

impl RTCSessionDescriptionMethods<crate::DomTypeHolder> for RTCSessionDescription {
    /// <https://w3c.github.io/webrtc-pc/#dom-sessiondescription>
    fn Constructor(
        cx: &mut JSContext,
        window: &Window,
        proto: Option<HandleObject>,
        description: &RTCSessionDescriptionInit,
    ) -> DomRoot<RTCSessionDescription> {
        // The RTCSessionDescription() constructor takes a dictionary argument, description, whose
        // content is used to initialize the new RTCSessionDescription object. This constructor is
        // deprecated; it exists for legacy compatibility reasons only.
        RTCSessionDescription::new(
            cx,
            window,
            proto,
            description,
        )
    }

    /// <https://w3c.github.io/webrtc-pc/#dom-rtcsessiondescription-type>
    fn Type(&self) -> RTCSdpType {
        self.type_
    }

    /// <https://w3c.github.io/webrtc-pc/#dom-rtcsessiondescription-sdp>
    fn Sdp(&self) -> DOMString {
        self.sdp.clone().root()
    }
}
