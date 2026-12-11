#include <qvpn_tools.hpp>

namespace QVPN {

	namespace Core {

		namespace Tools {

#ifdef _WIN32

			static QVPNGlobalLogger<QVPNPlatform::WINDOWS> gLogger{};

#elif __linux__ // also defined in android

#ifdef __ANDROID__ // android branch

			static QVPNGlobalLogger<QVPNPlatform::ANDROID> gLogger{};
			
#else // Linux branch

			static QVPNGlobalLogger<QVPNPlatform::LINUX> gLogger{};

#endif


#endif

		}
	}

}

